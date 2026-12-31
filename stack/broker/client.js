// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The gateway's side of the broker process (GAS_BROKER_SOCKET). RemoteLedger
// stands where the gateway's SqliteSink stood: emit, device samples and the
// reads the gateway makes, and no write method of its own. The authority
// writers in gateway/tool_plane/broker.js find `brokerRemote` on it and send
// their call to the broker instead of writing. The gateway never opens the
// ledger file.
//
// Calls stay synchronous, as the sink's are: a worker thread owns the socket
// and the calling thread waits on Atomics until the reply or the timeout. A
// write the broker did not acknowledge, or a broker whose own ledger is not
// ok, turns ok() false for good (sink_contract.js), so the audit gate refuses
// every later call. An authority call that fails returns a refusal, never
// null: null means "no ledger" to the run handler, which would then run the
// call without a receipt.

import { statSync } from "node:fs";
import { dirname } from "node:path";
import { MessageChannel, Worker, receiveMessageOnPort } from "node:worker_threads";

import { capMintToEnvelope } from "../shared/catalog_admit.js";
import { LEASE_CODE } from "../shared/lease_authority.js";
import { auditRequired, envFlag, planAdmission } from "../gateway/tool_plane/disposition.js";
import { applyIdentityPatch, identityToWire } from "./identity_wire.js";
import { requestOnce } from "./protocol.js";

export const DEFAULT_TIMEOUT_MS = 5000;

// The only parts of the gateway's env the broker reads; it narrows with them.
const GATEWAY_ENV_KEYS = [
  "AXIS_ADMISSION_REFUSE",
  "AXIS_ADMISSION_REQUIRE_APPROVAL",
  "AXIS_HARNESS_ID",
  "AXIS_NEW_WORK",
  "AXIS_COMPLETE",
];

function gatewayEnv(env) {
  const out = {};
  for (const key of GATEWAY_ENV_KEYS) {
    if (env?.[key] != null) out[key] = String(env[key]);
  }
  return out;
}

/** Synchronous request/reply over one socket owned by a worker thread. */
export class SyncChannel {
  #signal = new Int32Array(new SharedArrayBuffer(4));
  #port;
  #worker;
  #timeoutMs;
  #nextId = 0;
  #closed = false;

  constructor({ socketPath, timeoutMs = DEFAULT_TIMEOUT_MS }) {
    this.#timeoutMs = timeoutMs;
    const { port1, port2 } = new MessageChannel();
    this.#port = port1;
    this.#worker = new Worker(new URL("./sync_worker.js", import.meta.url), {
      workerData: { socketPath, signal: this.#signal, port: port2 },
      transferList: [port2],
    });
    this.#worker.on("error", () => {});
    this.#worker.unref();
    this.#port.unref();
  }

  call(msg, { timeoutMs = this.#timeoutMs } = {}) {
    if (this.#closed) return { ok: false, error: "closed" };
    const id = ++this.#nextId;
    this.#port.postMessage({ id, msg });
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      // Read the counter before draining: a reply posted after the drain
      // changes it, so the wait below returns at once.
      const seen = Atomics.load(this.#signal, 0);
      const reply = this.#take(id);
      if (reply) return reply;
      const left = deadline - Date.now();
      if (left <= 0) return { id, ok: false, error: "broker_timeout" };
      Atomics.wait(this.#signal, 0, seen, left);
    }
  }

  #take(id) {
    for (;;) {
      const got = receiveMessageOnPort(this.#port);
      if (!got) return null;
      // Anything else answers a call that already timed out.
      if (got.message?.id === id) return got.message;
    }
  }

  close() {
    if (this.#closed) return;
    this.#closed = true;
    this.#port.close();
    void this.#worker.terminate();
  }
}

function refusedAdmit(args, { authorityStoreOk = false, crossLeaseState = false } = {}) {
  const env = args?.env ?? {};
  return {
    authorityStoreOk,
    leaseRevoked: false,
    unknownLease: false,
    staleEpoch: false,
    crossLeaseState,
    receipt: null,
    admission: planAdmission({
      sinkOk: authorityStoreOk,
      auditRequired: auditRequired(env),
      policyWouldDeny: args?.policyWouldDeny === true || envFlag(env, "AXIS_ADMISSION_REFUSE"),
      guardUnavailable: args?.guardUnavailable === true,
      workspaceNotSeeded: Boolean(args?.workspaceNotSeeded),
      requireApproval: args?.requireApproval === true || envFlag(env, "AXIS_ADMISSION_REQUIRE_APPROVAL"),
      crossLeaseState,
      policyDigest: args?.policyDigest ?? null,
      approver: args?.approver ?? null,
      evidence: args?.evidence ?? [],
    }),
  };
}

/** The authority writers of tool_plane/broker.js, as requests to the broker. */
export class BrokerRemote {
  constructor(ledger) {
    this.ledger = ledger;
  }

  #write(op, body) {
    return this.ledger.call(op, body, { write: true });
  }

  commitLineageStart({ identity, env = {} } = {}) {
    if (!identity) return { ok: false, minted: false, lookup: false, lease: null, code: LEASE_CODE.invalid_op };
    const r = this.#write("commitLineageStart", { identity: identityToWire(identity), env: gatewayEnv(env) });
    if (!r?.result) return { ok: false, minted: false, lookup: false, lease: null, code: LEASE_CODE.store_unavailable };
    applyIdentityPatch(identity, r.identity);
    return r.result;
  }

  commitLineageComplete({ identity, lease_id, command_id } = {}) {
    const r = this.#write("commitLineageComplete", {
      identity: identityToWire(identity),
      lease_id,
      command_id,
    });
    if (!r?.result) return { ok: false, minted: false, lookup: false, lease: null, code: LEASE_CODE.store_unavailable };
    applyIdentityPatch(identity, r.identity);
    return r.result;
  }

  /** A read: null when the broker did not answer, as without a ledger. */
  listResumableWork({ identity } = {}) {
    if (!identity) return null;
    return this.ledger.call("listResumableWork", { identity: identityToWire(identity) })?.result ?? null;
  }

  commitRunAdmit(args = {}) {
    // An M1 share copies between lease workspaces the broker cannot reach.
    if (args.shareRequest) return refusedAdmit(args, { authorityStoreOk: true, crossLeaseState: true });
    const { identity, env = {}, shareRequest: _share, stateRoot: _root, ...rest } = args;
    const r = this.#write("commitRunAdmit", {
      args: { ...rest, identity: identityToWire(identity), env: gatewayEnv(env) },
    });
    if (!r?.result) return refusedAdmit(args);
    applyIdentityPatch(identity, r.identity);
    return r.result;
  }

  commitHarnessStart({ identity, harness_sha256 } = {}) {
    const r = this.#write("commitHarnessStart", { identity: identityToWire(identity), harness_sha256 });
    return r?.result ?? { ok: false, reason: LEASE_CODE.store_unavailable, command_id: null };
  }

  commitServiceStart({ identity, service_sha256 } = {}) {
    const r = this.#write("commitServiceStart", { identity: identityToWire(identity), service_sha256 });
    return r?.result ?? { ok: false, reason: LEASE_CODE.store_unavailable, command_id: null };
  }

  attachTerminal(args = {}) {
    return this.#write("terminal.attach", args)?.result ?? { ok: false, reason: LEASE_CODE.store_unavailable };
  }

  checkTerminal(args = {}) {
    return this.ledger.call("terminal.check", args)?.result ?? { ok: false, reason: LEASE_CODE.store_unavailable };
  }

  detachTerminal(args = {}) {
    return this.#write("terminal.detach", args)?.result ?? { ok: false, reason: LEASE_CODE.store_unavailable };
  }

  commitTurnChild({ identity, envelope, approval = null, approver = null, approval_id = null, parent_lease_id = null, egress = [], catalog = null, category = null, plan_digest = null, subagent = false, ttl_sec = null, tools = [], succeeds = null, env = {} } = {}) {
    const r = this.#write("commitTurnChild", {
      args: {
        identity: identityToWire(identity),
        envelope: envelope ?? null,
        approval,
        approver,
        approval_id,
        parent_lease_id,
        egress,
        catalog,
        category,
        plan_digest,
        subagent: subagent === true,
        ttl_sec,
        tools,
        succeeds,
        env: gatewayEnv(env),
      },
    });
    return r?.result ?? { minted: false, held: true, lease: null, reason: LEASE_CODE.store_unavailable };
  }

  /** Whether the lease still holds what it was granted under, as the broker
   *  sees it (it may revoke the leases a catalog edit left out of fit first). */
  authorityStatus({ lease_id, tools = [] } = {}) {
    return this.#write("authorityStatus", { args: { lease_id, tools } })?.result ?? { ok: false, reason: LEASE_CODE.store_unavailable };
  }

  /** The id of what an approval for the row `label` is asked under now, or null when the broker cannot be asked. */
  currentAuthority({ label = null, labels = [], selected = labels, tools = [] } = {}) {
    return this.ledger.call("currentAuthority", { args: { label, labels, selected, tools } })?.result ?? null;
  }

  outsideAuthority(args) {
    return this.#write("outsideAuthority", { args })?.result ?? null;
  }

  takeOutsideTool(args) {
    return this.#write("takeOutsideTool", { args })?.result ?? { ok: false, reason: "store_unavailable" };
  }

  webAuthority(args) {
    return this.#write("webAuthority", { args })?.result ?? null;
  }

  stagingAuthority(args) {
    return this.#write("stagingAuthority", { args })?.result ?? null;
  }

  recordLeaseDependencies({ lease_id, sources = [] } = {}) {
    const r = this.#write("recordLeaseDependencies", { args: { lease_id, sources } })?.result;
    return typeof r?.ok === "boolean" ? r : { ok: false, reason: LEASE_CODE.store_unavailable, dependency: null, recorded: [] };
  }

  carryChildren({ from_lease_id, to_lease_id, tools = [] } = {}) {
    return (
      this.#write("carryChildren", { args: { from_lease_id, to_lease_id, tools } })?.result ?? {
        carried: [],
        dropped: [],
        reason: LEASE_CODE.store_unavailable,
      }
    );
  }

  commitCatalogChildren({ parent_lease_id, decisions, leaseIdFor = null, maxEnvelope = null, presented_lease_id = null, turn_lease_id = null } = {}) {
    const leaseIds = {};
    if (typeof leaseIdFor === "function") {
      for (const d of decisions) {
        const id = d?.label != null ? leaseIdFor(d.label) : null;
        if (id) leaseIds[d.label] = id;
      }
    }
    const r = this.#write("commitCatalogChildren", {
      args: { parent_lease_id, decisions, leaseIds, maxEnvelope, presented_lease_id, turn_lease_id },
    });
    if (Array.isArray(r?.result)) return r.result;
    return capMintToEnvelope(decisions, maxEnvelope).map((d) =>
      d?.mint ? { ...d, lease_id: null, reason: d.reason || LEASE_CODE.store_unavailable } : { ...d, lease_id: null },
    );
  }

  retireLeaseCone(lease_id, { end = null } = {}) {
    const r = this.#write("retireLeaseCone", end ? { lease_id, end } : { lease_id });
    return Array.isArray(r?.result) ? r.result : [];
  }

  retireTurnCone(lease_id, keep = [], { over = false, aside = false } = {}) {
    const r = this.#write("retireTurnCone", { lease_id, keep, over, ...(aside ? { aside: true } : {}) });
    return {
      revoked: Array.isArray(r?.result?.revoked) ? r.result.revoked : [],
      kept: Array.isArray(r?.result?.kept) ? r.result.kept : [],
    };
  }

  commitPolicyProbe({ session, targets = [] } = {}) {
    return this.#write("commitPolicyProbe", { args: { session, targets } })?.result ?? { ok: false, reason: "store_unavailable" };
  }

  commitPublishGrant(grant) {
    return this.#write("commitPublishGrant", { grant })?.result ?? { ok: false, reason: "store_unavailable", grant: null };
  }

  consumePublishGrant(command_id, receipt) {
    return (
      this.#write("consumePublishGrant", { command_id, receipt })?.result ?? {
        ok: false,
        reason: "store_unavailable",
        grant: null,
      }
    );
  }

  commitPublishExport(row) {
    return this.#write("commitPublishExport", { row })?.result ?? { ok: false, reason: "store_unavailable" };
  }

  freezePublishExport(command_id, paths) {
    return this.#write("freezePublishExport", { command_id, paths })?.result ?? { ok: false, reason: "store_unavailable" };
  }

  campaignPublishExport(campaign_id, repo = "") {
    return (
      this.ledger.call("campaignPublishExport", { campaign_id, repo })?.result ?? {
        ok: false,
        reason: "store_unavailable",
        writer_lease_id: null,
        manifest: [],
      }
    );
  }
}

/** The gateway's ledger when the broker is its own process. */
export class RemoteLedger {
  #channel;
  #target;
  #openError = null;
  #brokerOk = true;
  #dropped = 0;
  #lastError = null;
  #closed = false;

  constructor({ socketPath, timeoutMs = DEFAULT_TIMEOUT_MS, channel = null } = {}) {
    this.#target = socketPath;
    this.#channel = channel ?? new SyncChannel({ socketPath, timeoutMs });
    this.brokerRemote = new BrokerRemote(this);
    const hello = this.#channel.call({ op: "health" });
    if (hello?.ledger_ok === false) this.#brokerOk = false;
    if (!hello?.ok) {
      this.#openError = hello?.error || "broker_unavailable";
      this.#lastError = this.#openError;
      console.error("[broker-ledger] broker not reachable:", this.#openError);
    }
  }

  /** One request; never throws. Null unless the broker answered ok. A write
   *  it did not acknowledge is counted as dropped. */
  call(op, body = {}, { write = false } = {}) {
    if (this.#closed) {
      if (write) this.#drop("ledger is closed");
      return null;
    }
    const reply = this.#channel.call({ op, ...body });
    if (reply?.ledger_ok === false) this.#brokerOk = false;
    if (reply?.ok) return reply;
    this.#lastError = reply?.error || "broker_unavailable";
    if (write) this.#drop(this.#lastError);
    return null;
  }

  #drop(error) {
    this.#dropped += 1;
    this.#lastError = error;
    console.error("[broker-ledger] write not recorded:", error);
  }

  /** Is the record complete? Sticky, as the local sink's is. */
  ok() {
    return this.#openError === null && this.#dropped === 0 && this.#brokerOk;
  }

  health() {
    return { ok: this.ok(), target: `broker:${this.#target}`, dropped: this.#dropped, lastError: this.#lastError };
  }

  emit(event) {
    this.call("emit", { event }, { write: true });
    return event;
  }

  /** Not an event: a lost sample does not turn ok() false. */
  recordDeviceSample(sample) {
    if (!sample) return false;
    return this.call("device_sample", { sample })?.result === true;
  }

  leases() {
    const read = (lease_id) => (lease_id ? this.call("lease.get", { lease_id }) : null);
    const withdrawnChain = (lease_id) => read(lease_id)?.withdrawn ?? null;
    return {
      get: (lease_id) => read(lease_id)?.result ?? null,
      withdrawnChain,
      withdrawnLease: (lease_id) => {
        const hit = withdrawnChain(lease_id);
        return hit?.lease_id === lease_id ? hit.withdrawal : null;
      },
      stoppedAmong: (lease_ids) => {
        if (!lease_ids?.length) return [];
        const stopped = this.call("lease.stopped", { lease_ids })?.result;
        return Array.isArray(stopped) ? stopped : [];
      },
    };
  }

  publishGrant(command_id) {
    return command_id ? this.call("grant.get", { command_id })?.result ?? null : null;
  }

  lastAppliedPush({ campaign_id, repo, ref } = {}) {
    return campaign_id && repo && ref ? this.call("push.last", { campaign_id, repo, ref })?.result ?? null : null;
  }

  campaignPublishExport(campaign_id, repo = "") {
    return this.brokerRemote.campaignPublishExport(campaign_id, repo);
  }

  latestTurnEnvelope(session, turn) {
    return session ? this.call("turn_envelope", { session, turn })?.result ?? null : null;
  }

  registryHistory(campaign_id) {
    return campaign_id ? this.call("registry.history", { campaign_id })?.result ?? null : null;
  }

  taintHistory(campaign_id) {
    return campaign_id ? this.call("taint.history", { campaign_id })?.result ?? null : null;
  }

  flush() {
    return Promise.resolve();
  }

  close() {
    if (!this.#closed) {
      this.#closed = true;
      this.#channel.close();
    }
    return Promise.resolve();
  }
}

/** Refuses a broker socket another principal could have put there: the
 *  socket and its directory must belong to `uid`, and the directory must
 *  not be writable by anyone else. */
export function verifyBrokerSocket(socketPath, uid) {
  if (!Number.isInteger(uid)) return { ok: false, reason: "no_broker_uid" };
  try {
    const sock = statSync(socketPath);
    const dir = statSync(dirname(socketPath));
    if (sock.uid !== uid) return { ok: false, reason: "socket_owner" };
    if (dir.uid !== uid) return { ok: false, reason: "socket_dir_owner" };
    if ((dir.mode & 0o022) !== 0) return { ok: false, reason: "socket_dir_writable" };
    return { ok: true, reason: null };
  } catch (e) {
    return { ok: false, reason: e.code === "ENOENT" ? "no_socket" : "socket_stat" };
  }
}

/**
 * GAS_BROKER_SOCKET set: the gateway's ledger is the broker process. In
 * production the socket must be owned by another uid, so the gateway cannot
 * be its own broker. Unset: null (the gateway opens AUDIT_DB itself).
 */
export function brokerLedgerFromEnv(env = process.env, { production = false, getuid = process.getuid } = {}) {
  const socketPath = String(env.GAS_BROKER_SOCKET || "").trim();
  if (!socketPath) return null;
  if (production && typeof getuid === "function") {
    let owner;
    try {
      owner = statSync(socketPath).uid;
    } catch (e) {
      throw new Error(`GAS_BROKER_SOCKET ${socketPath}: ${e.message}`);
    }
    if (owner === getuid()) {
      throw new Error(`GAS_BROKER_SOCKET ${socketPath} is owned by the gateway's uid; run the broker as its own user`);
    }
  }
  const timeoutMs = Number(env.GAS_BROKER_TIMEOUT_MS || DEFAULT_TIMEOUT_MS);
  return new RemoteLedger({
    socketPath,
    timeoutMs: Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : DEFAULT_TIMEOUT_MS,
  });
}

/**
 * The credential proxy's and file hop's broker: one request per check. With
 * `uid`, the socket must pass verifyBrokerSocket before every request. Never
 * rejects; a broker that cannot be asked is a refusal.
 */
export function brokerChecker({ socketPath, uid = null, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
  return async (msg) => {
    if (uid !== null) {
      const v = verifyBrokerSocket(socketPath, uid);
      if (!v.ok) return { ok: false, error: `broker_${v.reason}` };
    }
    const reply = await requestOnce(socketPath, msg, { timeoutMs });
    if (reply?.ok === true) return reply;
    const refused = { ok: false, error: reply?.error || "broker_refused" };
    // A refusal the broker recorded names its row; one it never gave does not.
    if (typeof reply?.check_id === "string") refused.check_id = reply.check_id;
    return refused;
  };
}

/** GAS_BROKER_PROXY_SOCKET (+ GAS_BROKER_UID) for the credential proxy and
 *  the file hop. Production requires both. Unset outside production: null. */
export function brokerCheckerFromEnv(env = process.env, { production = false } = {}) {
  const socketPath = String(env.GAS_BROKER_PROXY_SOCKET || "").trim();
  const rawUid = String(env.GAS_BROKER_UID || "").trim();
  const uid = rawUid === "" ? null : Number(rawUid);
  if (!socketPath) {
    if (production) throw new Error("GAS_BROKER_PROXY_SOCKET unset");
    return null;
  }
  if (uid !== null && !Number.isInteger(uid)) throw new Error(`GAS_BROKER_UID ${rawUid} is not a uid`);
  if (production && uid === null) throw new Error("GAS_BROKER_UID unset");
  return brokerChecker({ socketPath, uid });
}

/** APPROVER_BROKER_SOCKET (+ GAS_BROKER_UID) for the approver: it records each
 *  turn it approves there. Production requires both. Unset outside production: null. */
export function brokerApprovalRecorderFromEnv(env = process.env, { production = false } = {}) {
  const socketPath = String(env.APPROVER_BROKER_SOCKET || "").trim();
  const rawUid = String(env.GAS_BROKER_UID || "").trim();
  const uid = rawUid === "" ? null : Number(rawUid);
  if (!socketPath) {
    if (production) throw new Error("APPROVER_BROKER_SOCKET unset");
    return null;
  }
  if (uid !== null && !Number.isInteger(uid)) throw new Error(`GAS_BROKER_UID ${rawUid} is not a uid`);
  if (production && uid === null) throw new Error("GAS_BROKER_UID unset");
  const ask = brokerChecker({ socketPath, uid });
  return (record) => ask({ op: "approval.record", ...record });
}

/** The same socket for an approver's row withdrawals (broker/row_withdrawal.js):
 *  op withdraw | restore | list. Null where brokerApprovalRecorderFromEnv is. */
export function brokerRowsFromEnv(env = process.env, { production = false } = {}) {
  const socketPath = String(env.APPROVER_BROKER_SOCKET || "").trim();
  if (!socketPath) {
    if (production) throw new Error("APPROVER_BROKER_SOCKET unset");
    return null;
  }
  const rawUid = String(env.GAS_BROKER_UID || "").trim();
  const uid = rawUid === "" ? null : Number(rawUid);
  if (uid !== null && !Number.isInteger(uid)) throw new Error(`GAS_BROKER_UID ${rawUid} is not a uid`);
  if (production && uid === null) throw new Error("GAS_BROKER_UID unset");
  const ask = brokerChecker({ socketPath, uid });
  return (op, msg = {}) => ask({ ...msg, op: `row.${op}` });
}

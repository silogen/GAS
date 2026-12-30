// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The gateway's side of services (GAS_SERVICE_PORTS=on): the open_service and
// close_service tools. A service is a server left running in the session
// sandbox, such as a dev server, which the session's owner opens in their
// browser (isolation_sandbox/README.md, "Services").
//
// Opening one takes, in order: a session its owner started at the session
// door (the link goes to them, never to the model); an untainted session; the
// turn's own lease, live, with the catalog's `services` egress; the lease's
// verified AXIS policy; an approver's approval of exactly this service; the
// broker's service receipt for its digest; the sandbox helper's start, as
// the service's own uid; a port on 127.0.0.1 (service_port.js); and the
// ledger's axis.service_open. Anything missing refuses it, and what was
// started is stopped.
//
// It stays open until close_service, or until its lease is no longer live at
// the epoch it opened under (the turn ended, a revoke, an authority change,
// an expiry) or holds work from a lease that was stopped, its turn's lease is
// set aside for a later turn, its lease leaves the sandbox, the session is tainted, no
// request came for GAS_SERVICE_IDLE_S, or the gateway closes. A rebuilt lease,
// or one taken back, does not bring it back. axis.service_traffic records its counts while they
// change, and axis.service_close how and why it ended.

import { randomUUID } from "node:crypto";
import { join } from "node:path";

import { egressHasAudience } from "../shared/catalog.js";
import { liveLease } from "../broker/checks.js";
import { LEASE_STATE } from "../shared/lease_authority.js";
import { execArgv, serviceDigest } from "../isolation_sandbox/client/isolation_sandbox.js";
import { redactCommand } from "./tool_plane/axis.js";
import { commitServiceStart } from "./tool_plane/broker.js";
import { emitDurable } from "./tool_plane/fallback_sink.js";
import { buildServiceEvent } from "./tool_plane/sqlite_events.js";
import { createServicePort } from "./service_port.js";

export const SERVICE_ID = /^[a-z0-9-]{1,64}$/;
const ENV_KEY = /^[A-Z_][A-Z0-9_]{0,63}$/;
export const SERVICE_LIMITS = Object.freeze({ services: 2, command_chars: 4096, env: 16, env_chars: 1024, ready_s: 120 });
export const SERVICE_IDLE_S = 1800;
const CHECK_MS = 5000;
const TRAFFIC_MS = 60_000;

export const servicePortsOn = (env = {}) => String(env.GAS_SERVICE_PORTS ?? "").trim() === "on";

export function serviceIdleS(env = {}) {
  const n = Number(String(env.GAS_SERVICE_IDLE_S ?? "").trim() || SERVICE_IDLE_S);
  return Number.isFinite(n) && n >= 60 ? Math.min(n, 86_400) : SERVICE_IDLE_S;
}

export const OPEN_SERVICE_DESCRIPTION =
  "Start a server from this work's workspace, such as a dev server, and open it to the person who started this session, in " +
  "their browser. It runs in the sandbox as its own user, with no network, from the turn's lease, and must listen on the unix " +
  "socket at $GAS_SERVICE_SOCKET, not a TCP port: for example `gunicorn --bind unix:$GAS_SERVICE_SOCKET app:app`, " +
  "`uvicorn --uds $GAS_SERVICE_SOCKET app:app`, or Node's `server.listen(process.env.GAS_SERVICE_SOCKET)`. command runs " +
  "with bash -c. Plain HTTP request and response only (no websockets). Each open is approved. The person gets the link; you " +
  "do not, and you cannot reach the server yourself. It runs until close_service, the end of this turn's lease, a taint, or " +
  "a long idle, and is not started again by itself.";

export const CLOSE_SERVICE_DESCRIPTION = "Stop a service open_service started, and close its link.";

const REFUSED = {
  bad_request: "the request is not one open_service takes",
  no_sandbox: "this gateway runs no session sandbox, where services run",
  no_owner: "only a session its owner started at the session door has someone to give the link to",
  tainted: "the session has read outside content, and a tainted session opens no service",
  already_open: "a service with this id is open; close_service it first",
  too_many: `a session has at most ${SERVICE_LIMITS.services} services open`,
  no_services_lease: "this turn's lease does not carry the catalog's services route (the catalog row was not admitted for this request)",
  lease_ended: "the turn's lease ended, was set aside, or holds work from a lease that was stopped while the approver decided",
  policy_unavailable: "the turn's lease has no verified AXIS policy to run a service under",
  no_approver: "opening a service needs an approver, and no approver service is set",
  not_approved: "the approver did not approve it",
  no_receipt: "the broker gave no service receipt",
  not_started: "the sandbox did not start it",
  no_port: "the gateway could not open a port for it",
  audit_unavailable: "the ledger did not take its open, so it was stopped",
};

/** The request's own faults, before anything is asked: null when it is one open_service takes. */
export function serviceRequestFault({ service_id, command, env = {}, ready_s } = {}) {
  if (typeof service_id !== "string" || !SERVICE_ID.test(service_id)) return "service_id is a-z, 0-9 and -, at most 64";
  if (typeof command !== "string" || !command.trim() || command.length > SERVICE_LIMITS.command_chars) {
    return `command is a non-empty string of at most ${SERVICE_LIMITS.command_chars} characters`;
  }
  if (env === null || typeof env !== "object" || Array.isArray(env)) return "env maps names to strings";
  const keys = Object.keys(env);
  if (keys.length > SERVICE_LIMITS.env) return `env has at most ${SERVICE_LIMITS.env} names`;
  for (const k of keys) {
    if (!ENV_KEY.test(k) || k.startsWith("GAS_")) return `env name ${k} is not one a service takes (A-Z, 0-9, _, not GAS_)`;
    if (typeof env[k] !== "string" || env[k].length > SERVICE_LIMITS.env_chars) return `env ${k} is a string of at most ${SERVICE_LIMITS.env_chars} characters`;
  }
  if (ready_s !== undefined && !(Number.isInteger(ready_s) && ready_s >= 1 && ready_s <= SERVICE_LIMITS.ready_s)) {
    return `ready_s is a whole number of seconds from 1 to ${SERVICE_LIMITS.ready_s}`;
  }
  return null;
}

/**
 * @param {{
 *   env?: object, sink: object, fallback?: object, identity: object, stateRoot: string,
 *   executor: () => object|null, // the session sandbox executor
 *   approver: object|null, emitApproval: (phase: string, approval: object) => void,
 *   requester?: () => object|null, taintSummary?: (taint: object) => object|null,
 *   isTainted: () => boolean, ownerKnown: () => boolean, currentTurn: () => number|null,
 *   prepare: () => Promise<{ call?: object, policyPath?: string|null, policyVerified?: boolean, limits?: object|null, reason?: string|null }>,
 *   usable?: (leaseId: string) => boolean,
 *   createPort?: typeof createServicePort, log?: (...a: unknown[]) => void,
 *   checkMs?: number, trafficMs?: number, now?: () => number,
 * }} opts
 *   usable() says whether a call could run on a lease now: with a broker only
 *   its writer sees whether the work the lease holds was stopped.
 *   prepare() readies the turn's lease for a call (session, turn lease, its
 *   seeded directory) and returns that call's identity, the lease's policy
 *   file and whether it verified, and its limits; or a reason it cannot.
 */
export function createServiceTool({
  env = {},
  sink,
  fallback = null,
  identity,
  stateRoot,
  executor,
  approver,
  emitApproval,
  requester = () => null,
  taintSummary = () => null,
  isTainted,
  ownerKnown,
  currentTurn,
  prepare,
  usable = (leaseId) => liveLease(sink, leaseId, { now: Date.now() / 1000 }).ok,
  createPort = createServicePort,
  log = () => {},
  checkMs = CHECK_MS,
  trafficMs = TRAFFIC_MS,
  now = () => Date.now(),
}) {
  const idleMs = serviceIdleS(env) * 1000;
  /** @type {Map<string, object>} open services by id */
  const open = new Map();
  let closing = false;

  const record = (kind, rec) => {
    const out = emitDurable({ sqliteSink: sink, fallbackSink: fallback, event: buildServiceEvent(identity, kind, rec) });
    return Boolean(out?.sqliteOk || out?.fallbackOk);
  };

  const refused = (why, detail = null) => {
    log(`open_service refused: ${why}${detail ? ` (${detail})` : ""}`);
    return `[blocked] open_service refused: ${REFUSED[why] ?? why}${detail ? `: ${detail}` : ""}\n`;
  };

  function leaseRow(id) {
    try {
      return id ? sink.leases?.()?.get?.(id) ?? null : null;
    } catch {
      return null;
    }
  }

  /** The lease is live at the epoch the service opened under, and a call
   *  could run on it now. */
  function stillLive(svc) {
    const lease = leaseRow(svc.lease_id);
    if (!lease || lease.state !== LEASE_STATE.ACTIVE) return false;
    if (lease.expiry && Number(lease.expiry) <= now() / 1000) return false;
    return Number(lease.lease_epoch) === svc.lease_epoch && usable(svc.lease_id);
  }

  async function approve(service, call) {
    const approval = {
      approval_id: randomUUID(),
      kind: "service",
      session: identity.session,
      turn: currentTurn(),
      service_id: service.service_id,
      lease_id: call.lineage.lease_id,
      requester: requester(),
      taint: taintSummary(identity.taint),
      requested_at: now() / 1000,
    };
    // The ledger keeps the redacted command and the env's names; the approver sees what runs.
    emitApproval("pending", { ...approval, command: redactCommand(service.command), env_keys: Object.keys(service.env).sort() });
    const d = await approver.request({ ...approval, command: service.command, env: service.env });
    emitApproval("decided", {
      approval_id: approval.approval_id,
      kind: "service",
      decision: d.decision,
      approver: d.approver ?? null,
      reason: d.reason ?? null,
      latency_ms: Math.round(((d.decided_at ?? now() / 1000) - approval.requested_at) * 1000),
    });
    return { approval_id: approval.approval_id, decision: d.decision, approver: d.approver ?? null };
  }

  function traffic(svc, { last = false } = {}) {
    const counts = svc.port.counts();
    const key = JSON.stringify(counts);
    if (key === svc.recorded) return;
    svc.recorded = key;
    if (!record("traffic", { service_id: svc.service_id, lease_id: svc.lease_id, ...counts, ...(last ? { last: true } : {}) })) {
      log(`service ${svc.service_id}: its traffic was not recorded`);
    }
  }

  async function close(id, reason) {
    const svc = open.get(id);
    if (!svc) return false;
    open.delete(id);
    clearInterval(svc.timer);
    await svc.port.close().catch(() => {});
    const stopped = await Promise.resolve(executor()?.stopService(id)).catch(() => false);
    traffic(svc, { last: true });
    const ok = record("close", {
      service_id: id,
      lease_id: svc.lease_id,
      reason,
      stopped: Boolean(stopped),
      opened_at: svc.opened_at,
      duration_s: Math.round((now() - svc.opened_ms) / 1000),
      ...svc.port.counts(),
    });
    if (!ok) log(`service ${id}: its close was not recorded`);
    log(`service ${id} closed: ${reason}`);
    return true;
  }

  function watch(svc) {
    let sinceTraffic = now();
    svc.timer = setInterval(() => {
      if (!open.has(svc.service_id)) return;
      let why = null;
      if (isTainted()) why = "tainted";
      else if (!stillLive(svc)) why = "lease_ended";
      else if (now() - svc.port.lastActivity() >= idleMs) why = "idle";
      if (why) {
        void close(svc.service_id, why);
        return;
      }
      if (now() - sinceTraffic >= trafficMs) {
        sinceTraffic = now();
        traffic(svc);
      }
    }, checkMs);
    svc.timer.unref?.();
  }

  /** One open_service call. Returns the text the model reads. */
  async function openService(args = {}) {
    const service = { service_id: args.service_id, command: args.command, env: args.env ?? {}, ready_s: args.ready_s };
    const fault = serviceRequestFault(service);
    if (fault) return refused("bad_request", fault);
    const id = service.service_id;
    const ex = executor();
    if (closing || !ex) return refused("no_sandbox");
    if (!ownerKnown()) return refused("no_owner");
    if (isTainted()) return refused("tainted");
    if (open.has(id)) return refused("already_open");
    if (open.size >= SERVICE_LIMITS.services) return refused("too_many");
    const ready = await prepare();
    const call = ready?.call;
    if (!call || ready.reason) return refused("no_services_lease", ready?.reason ?? null);
    const leaseId = call.lineage?.lease_id;
    const lease = leaseRow(leaseId);
    if (!leaseId || leaseId !== call.turnLeaseId || !lease || lease.state !== LEASE_STATE.ACTIVE || !egressHasAudience(lease.egress, "services")) {
      return refused("no_services_lease");
    }
    if (!ready.policyPath || ready.policyVerified !== true) return refused("policy_unavailable");
    if (!approver) return refused("no_approver");
    const decided = await approve(service, call);
    if (decided.decision !== "approved") return refused("not_approved", decided.decision);
    if (isTainted()) return refused("tainted");
    if (!usable(leaseId)) return refused("lease_ended");
    if (open.has(id) || open.size >= SERVICE_LIMITS.services) return refused(open.has(id) ? "already_open" : "too_many");

    const argv = execArgv(service.command);
    const service_sha256 = serviceDigest({ serviceId: id, argv, env: service.env });
    const receipt = commitServiceStart(sink, { identity: call, service_sha256 });
    if (!receipt?.ok) return refused("no_receipt", receipt?.reason ?? null);
    const started = await ex.startService({
      serviceId: id,
      lease: call.lineage,
      workspace: join(stateRoot, leaseId),
      command: service.command,
      env: service.env,
      policyPath: ready.policyPath,
      limits: ready.limits ?? null,
      readyMs: (service.ready_s ?? 30) * 1000,
      receipt,
    });
    if (!started?.ok) {
      const tail = String(started?.message ?? "").slice(-2000);
      return refused("not_started", `${started?.kind ?? "refused"}${tail ? `\n${tail}` : ""}`);
    }

    const port = createPort({ connect: () => ex.connectService(id), log });
    let url;
    try {
      ({ url } = await port.listen());
    } catch (e) {
      await ex.stopService(id);
      return refused("no_port", e.message || String(e));
    }
    const opened_ms = now();
    const svc = {
      service_id: id,
      lease_id: leaseId,
      lease_epoch: Number(lease.lease_epoch),
      opened_at: opened_ms / 1000,
      opened_ms,
      url,
      port,
      recorded: null,
      timer: null,
    };
    const openRow = {
      service_id: id,
      lease_id: leaseId,
      lease_epoch: svc.lease_epoch,
      command_redacted: redactCommand(service.command),
      env_keys: Object.keys(service.env).sort(),
      service_sha256,
      command_id: receipt.command_id,
      approval_id: decided.approval_id,
      approver: decided.approver,
      policy_digest: call.lineage.policy_digest ?? null,
      // Only the per-call backend supports services. Readiness is
      // evidence of launch, not a new measurement of containment.
      axis_mode_requested: identity.requestedAxisMode ?? "per_call",
      axis_mode_effective: started.effectiveAxisMode ?? null,
      axis_invoked: started.effectiveAxisMode === "per_call" ? true : null,
      axis_enforced: null,
      axis_starts: started.effectiveAxisMode === "per_call" ? 1 : null,
      supervisor_starts: 0,
      sandbox_starts: started.sandboxStarts ?? null,
      wall_ms: started.durationMs ?? null,
      uid: started.report?.uid ?? null,
      host_port: new URL(url).port ? Number(new URL(url).port) : null,
      owner_uid: identity.uid ?? null,
    };
    if (closing || !record("open", openRow)) {
      await port.close().catch(() => {});
      await ex.stopService(id);
      return refused(closing ? "no_sandbox" : "audit_unavailable");
    }
    open.set(id, svc);
    watch(svc);
    log(`service ${id} open on 127.0.0.1:${openRow.host_port} from ${leaseId}`);
    return (
      `Service ${id} is running and open to the session's owner, who gets its link at the session door; you do not. ` +
      `It runs from lease ${leaseId} until close_service, the end of that lease, a taint, or ${Math.round(idleMs / 60_000)} minutes ` +
      "without a request. Its output goes to service.log in its own directory, which tools cannot read.\n"
    );
  }

  /** One close_service call. */
  async function closeService(args = {}) {
    const id = args?.service_id;
    if (typeof id !== "string" || !SERVICE_ID.test(id)) return "[blocked] close_service refused: service_id is a-z, 0-9 and -, at most 64\n";
    return (await close(id, "closed")) ? `Service ${id} is stopped and its link closed.\n` : `No service ${id} is open.\n`;
  }

  return {
    openService,
    closeService,
    /** `leaseId` left the sandbox, or was set aside: its services are closed. */
    released(leaseId, reason = "release") {
      for (const svc of [...open.values()]) if (svc.lease_id === leaseId) void close(svc.service_id, `lease_released:${reason}`);
    },
    /** What the session door shows the owner: each open service's link. */
    view() {
      return [...open.values()].map((s) => ({ service_id: s.service_id, url: s.url, lease_id: s.lease_id, opened_at: s.opened_at }));
    },
    /** The gateway is closing: every service is closed, and its end recorded. */
    async close() {
      closing = true;
      await Promise.all([...open.keys()].map((id) => close(id, "gateway_closing")));
    },
  };
}

// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The broker as its own process. It opens AUDIT_DB and is the only process
// that writes it. Four sockets, one per principal:
//
//   gateway socket  the gateway's ledger: events, device samples, the reads
//                   it makes, and the authority writers of
//                   gateway/tool_plane/broker.js (lineage start, run admit and
//                   receipt, turn and catalog children, retire, publish
//                   export, grant and consume).
//   helper socket   the sandbox helper redeems a run receipt before each exec,
//                   a harness receipt before it starts the harness, and a
//                   service receipt before it starts a service.
//   proxy socket    the credential proxy and the file hop check a ticket, an
//                   apply or the root lease a person's token is asked under,
//                   against live STATE.
//   approver socket the approver service records each turn it approves
//                   (broker/approvals.js). With this socket, a turn lease
//                   that needs an approver and a catalog child whose row
//                   needs approval mint only against such a record; the
//                   approver a gateway names, or an "approved" reason on its
//                   decisions, counts only on a development broker without it.
//
// Which principal can reach which socket is file ownership and mode (see
// platforms/halo/install_broker.sh), not anything a client says. What the
// gateway sends is a claim: the identity it presents is checked against
// STATE, the env it sends can only narrow admission, and it cannot write an
// event the broker owns. Policy files, pins, the default policy and the
// catalog come from this process's own env: a turn or catalog lease is
// minted from the broker's own catalog row, and the gateway's proposal can
// only narrow it.
//
// Requests are answered one at a time on one thread, so a redeem and the
// admit or revoke it depends on never interleave.
//
// As the ledger's only writer it also runs the ledger's checks
// (shared/ledger_checkpoint.js startLedgerChecks): STATE against the
// authority log at start, and the signed checkpoints and their witness
// (LEDGER_* in this process's env). Before its first checkpoint it measures
// the code, catalog and policies it runs under into a TPM PCR, and quotes
// them with each checkpoint (broker/attestation.js, GAS_ATTEST_*). It serves
// once those checks pass.

import net from "node:net";
import { randomBytes } from "node:crypto";
import { chmodSync, chownSync, existsSync, unlinkSync } from "node:fs";
import { isMainThread } from "node:worker_threads";

import { authorityConfigured, loadAuthority } from "../shared/authority_manifest.js";
import { checkAuthorityFiles } from "../shared/authority_files.js";
import { capMintToEnvelope, childGrantsFromCatalog, turnGrantFromCatalog } from "../shared/catalog_admit.js";
import { authorityCatalog } from "../shared/authority_epoch.js";
import { policyTracker } from "../shared/policy_versions.js";
import { brokerProductionGuard, catalogPathFromEnv, gasProfile, isProduction, loadPinnedCatalog } from "../shared/gas_profile.js";
import { startLedgerChecks } from "../shared/ledger_checkpoint.js";
import { SqliteSink } from "../shared/sqlite_sink.js";
import * as writers from "../gateway/tool_plane/broker.js";
import { envFlag } from "../gateway/tool_plane/disposition.js";
import {
  DEFAULT_RECEIPT_TTL_S,
  attachTerminal,
  authorityAt,
  checkFileGrant,
  checkMailGrant,
  checkPersonLease,
  checkSqlGrant,
  checkTerminal,
  checkTicket,
  detachTerminal,
  liveLease,
  redeemHarness,
  redeemReceipt,
  redeemService,
} from "./checks.js";
import { approvalRecordFromWire, checkTurnApproval, childApproved, takeOutsideTool } from "./approvals.js";
import { listWithdrawals, restoreRow, supersedeWithdrawals, withdrawRow } from "./row_withdrawal.js";
import { measureStart } from "./attestation.js";
import { identityFromWire, identityPatch } from "./identity_wire.js";
import { APPROVER_OPS, BROKER_EVENTS, GATEWAY_OPS, HELPER_OPS, PROXY_OPS, readLines, send } from "./protocol.js";

const NARROWING_FLAGS = ["AXIS_ADMISSION_REFUSE", "AXIS_ADMISSION_REQUIRE_APPROVAL"];
const INTENT_FLAGS = ["AXIS_NEW_WORK", "AXIS_COMPLETE"];
// Test seams that pick apply-once command ids; a replayed id replays its result.
const COMMAND_ID_OVERRIDES = ["AXIS_LEASE_MINT_COMMAND_ID", "AXIS_LEASE_RENEW_COMMAND_ID"];

/** This process's env, narrowed by the gateway's admission flags. */
function callEnv(own, claimed) {
  const out = { ...own };
  for (const key of NARROWING_FLAGS) {
    if (envFlag(claimed, key)) out[key] = "1";
  }
  for (const key of INTENT_FLAGS) {
    if (envFlag(claimed, key)) out[key] = "1";
  }
  const harness = typeof claimed?.AXIS_HARNESS_ID === "string" ? claimed.AXIS_HARNESS_ID.trim().slice(0, 128) : "";
  if (harness) out.AXIS_HARNESS_ID = harness;
  for (const key of COMMAND_ID_OVERRIDES) delete out[key];
  return out;
}

/** The most leases one lease.stopped asks about: a gateway's running calls. */
const MAX_STOPPED_ASK = 256;

function str(v) {
  return typeof v === "string" && v ? v : null;
}

/**
 * The authority manifest, checked against the floor this ledger holds (every
 * version accepted at an earlier start) and recorded in it, with every file it
 * names. Leases minted from then on carry its version. Production refuses to
 * start without one or on any failure. Dev logs a failure: what the manifest
 * names is then refused at use, and without a manifest the .digest pins decide.
 */
export function acceptAuthority(sink, env, log) {
  const fail = (msg) => {
    if (isProduction(env)) throw new Error(`broker: ${msg}`);
    log(msg);
    return null;
  };
  if (!authorityConfigured(env)) {
    return isProduction(env) ? fail("GAS_AUTHORITY_MANIFEST unset: production mints only under a signed authority manifest") : null;
  }
  const seen = sink.authorityManifests();
  if (!seen) return fail("authority manifest: the ledger's earlier manifests cannot be read");
  const digests = new Map();
  let version = 0;
  for (const s of seen) {
    if (!digests.has(s.version)) digests.set(s.version, s.digest);
    version = Math.max(version, s.version);
  }
  const authority = loadAuthority(env, { floor: { version, digests } });
  if (!authority.ok) return fail(`authority manifest refused: ${authority.error || authority.reason}`);
  const bad = checkAuthorityFiles(env).filter((f) => !f.ok);
  if (bad.length) {
    return fail(`authority manifest v${authority.version}: ${bad.map((f) => `${f.name} ${f.reason} (${f.path})`).join(", ")}`);
  }
  const dropped = sink.health().dropped;
  sink.emit({
    event: "broker.authority_manifest",
    time: Date.now() / 1000,
    version: authority.version,
    manifest_digest: authority.digest,
    key_id: authority.key_id,
    created_at: authority.created_at,
    created_by: authority.created_by,
    floor: authority.floor,
    files: Object.fromEntries(authority.files),
  });
  if (sink.health().dropped !== dropped) return fail("authority manifest: the ledger did not record it");
  sink.leases()?.setAuthorityVersion(authority.version);
  log(`authority manifest v${authority.version} ${authority.digest} (key ${authority.key_id}, floor ${authority.floor})`);
  return authority;
}

function listen(server, path, gid) {
  const unix = process.platform !== "win32";
  if (unix && existsSync(path)) unlinkSync(path);
  return new Promise((resolve, reject) => {
    // Created 0600 and only then opened to the group: no window at the umask.
    const mask = unix && isMainThread ? process.umask(0o177) : null;
    const restore = () => {
      if (mask !== null) process.umask(mask);
    };
    server.once("error", (e) => {
      restore();
      reject(e);
    });
    server.listen(path, () => {
      restore();
      if (unix) {
        if (Number.isInteger(gid)) chownSync(path, -1, gid);
        chmodSync(path, 0o660);
      }
      resolve();
    });
  });
}

export async function startBroker({
  dbPath,
  gatewaySocket,
  helperSocket = null,
  proxySocket = null,
  approverSocket = null,
  gatewayGid = null,
  helperGid = null,
  proxyGid = null,
  approverGid = null,
  env = process.env,
  receiptTtlS = DEFAULT_RECEIPT_TTL_S,
  log = () => {},
  tpmTools = null,
} = {}) {
  if (!dbPath) throw new Error("broker: no ledger path");
  if (!gatewaySocket) throw new Error("broker: no gateway socket");
  const profile = gasProfile(env);
  const production = profile === "production";
  log(`profile=${profile}`);
  const guard = brokerProductionGuard(env);
  if (!guard.ok) throw new Error(`broker: GAS_PROFILE=production refused: ${guard.reasons.join("; ")}`);
  const sink = new SqliteSink({ dbPath });
  if (!sink.ok()) throw new Error(`broker: ledger ${dbPath}: ${sink.health().lastError}`);
  let catalog;
  let ledger;
  let authority = null;
  try {
    ledger = startLedgerChecks({
      sink,
      env,
      log: (m) => log(`ledger: ${m}`),
      emit: (event, fields) => sink.emit({ event, time: Date.now() / 1000, ...fields }),
      production,
      begin: false,
    });
    // In production a rollback, fork or rewrite found at start is fatal.
    await ledger.ready.catch((e) => {
      if (production) throw e;
      log(`ledger: ${e.message || e}`);
    });
    // The manifest's rollback floor is read from the ledger, so the ledger is vouched for first.
    authority = acceptAuthority(sink, env, log);
    catalog = loadPinnedCatalog(env, { log });
    // What this process grants under: the catalog it verified, narrowed by
    // any later edit of the file (shared/authority_epoch.js). The leases a
    // restart finds are checked against it before anything else is written.
    if (catalog) sink.authorityCatalog = authorityCatalog(catalog, { path: catalogPathFromEnv(env) });
    // The rules each call runs under, against the versions the ledger last
    // recorded (shared/policy_versions.js); a gateway whose admission rules
    // are not these is refused in production, recorded otherwise.
    sink.policyVersions = policyTracker(env, { since: sink.latestEvent("axis.policy.changed")?.versions ?? {} });
    sink.rulesAgreement = production ? "refuse" : "record";
    // A row withdrawal a newer catalog supersedes is lifted before anything is minted.
    if (catalog) supersedeWithdrawals(sink, { catalog, authority, log: (m) => log(`withdrawal: ${m}`) });
    writers.sweepAuthority(sink, env);
    await measureStart({ sink, env, dbPath, checkpointer: ledger?.checkpointer, production, log, tools: tpmTools });
    await ledger?.checkpointer?.begin();
  } catch (e) {
    await ledger?.checkpointer?.halt();
    await sink.close();
    throw new Error(`broker: ${e.message || e}`);
  }
  // AXIS_CATALOG_LEASE_MAP lets a test name catalog children; production mints its own ids.
  const gatewayLeaseIds = !isProduction(env);
  const gatewayApproves = !production && !approverSocket;
  // The catalog in force: the one loaded, narrowed by any later edit of the file.
  const inForce = () => sink.authorityCatalog?.current().catalog ?? catalog;

  const recorded = (fn) => {
    const before = sink.health().dropped;
    fn();
    return sink.health().dropped === before;
  };

  const gateway = {
    health: () => ({ ok: true }),
    emit: ({ event }) => {
      if (!event || typeof event !== "object" || Array.isArray(event) || typeof event.event !== "string") {
        return { ok: false, error: "invalid_event" };
      }
      if (BROKER_EVENTS.has(event.event)) return { ok: false, error: "broker_event" };
      return recorded(() => sink.emit(event)) ? { ok: true } : { ok: false, error: "emit_dropped" };
    },
    device_sample: ({ sample }) => ({ ok: true, result: sink.recordDeviceSample(sample ?? null) }),
    "lease.get": ({ lease_id }) => {
      const store = str(lease_id) ? sink.leases() : null;
      return { ok: true, result: store?.get(lease_id) ?? null, withdrawn: store?.withdrawnChain?.(lease_id) ?? null };
    },
    "lease.stopped": ({ lease_ids }) => ({
      ok: true,
      result: Array.isArray(lease_ids) ? sink.leases()?.stoppedAmong(lease_ids.slice(0, MAX_STOPPED_ASK).filter(str)) ?? [] : [],
    }),
    "grant.get": ({ command_id }) => ({ ok: true, result: sink.publishGrant(str(command_id)) }),
    "push.last": ({ campaign_id, repo, ref }) => ({
      ok: true,
      result: sink.lastAppliedPush({ campaign_id: str(campaign_id), repo: str(repo), ref: str(ref) }),
    }),
    turn_envelope: ({ session, turn }) => ({ ok: true, result: sink.latestTurnEnvelope(str(session), turn) }),
    "registry.history": ({ campaign_id }) => ({ ok: true, result: sink.registryHistory(str(campaign_id)) }),
    "taint.history": ({ campaign_id }) => ({ ok: true, result: sink.taintHistory(str(campaign_id)) }),
    commitLineageStart: ({ identity: wire, env: claimed }) => {
      const identity = identityFromWire(wire);
      const result = writers.commitLineageStart(sink, { identity, env: callEnv(env, claimed) });
      return { ok: true, result, identity: identityPatch(identity) };
    },
    commitLineageComplete: ({ identity: wire, lease_id, command_id }) => {
      const identity = identityFromWire(wire);
      const result = writers.commitLineageComplete(sink, {
        identity,
        lease_id: str(lease_id),
        command_id: str(command_id),
      });
      return { ok: true, result, identity: identityPatch(identity) };
    },
    listResumableWork: ({ identity: wire }) => ({
      ok: true,
      result: writers.listResumableWork(sink, { identity: identityFromWire(wire) }),
    }),
    commitRunAdmit: ({ args = {} }) => {
      if (!Number.isInteger(args.seq) || args.seq < 0) return { ok: false, error: "invalid_seq" };
      const identity = identityFromWire(args.identity);
      const result = writers.commitRunAdmit(sink, {
        identity,
        seq: args.seq,
        env: callEnv(env, args.env),
        argvRedacted: Array.isArray(args.argvRedacted) ? args.argvRedacted.map(String) : [],
        trace: args.trace && typeof args.trace === "object" ? { trace_id: args.trace.trace_id ?? null } : null,
        policyWouldDeny: args.policyWouldDeny === true,
        guardUnavailable: args.guardUnavailable === true,
        workspaceNotSeeded: str(args.workspaceNotSeeded),
        dependencyNotActive: str(args.dependencyNotActive),
        requireApproval: args.requireApproval === true,
        policyDigest: str(args.policyDigest),
        approver: str(args.approver),
        evidence: Array.isArray(args.evidence) ? args.evidence : [],
        tools: Array.isArray(args.tools) ? args.tools : [],
        rulesDigest: str(args.rulesDigest),
        native: writers.nativeBinding(args.native),
      });
      return { ok: true, result, identity: identityPatch(identity) };
    },
    commitHarnessStart: ({ identity: wire, harness_sha256 }) => ({
      ok: true,
      result: writers.commitHarnessStart(sink, {
        identity: identityFromWire(wire),
        harness_sha256: str(harness_sha256),
      }),
    }),
    commitServiceStart: ({ identity: wire, service_sha256 }) => ({
      ok: true,
      result: writers.commitServiceStart(sink, {
        identity: identityFromWire(wire),
        service_sha256: str(service_sha256),
      }),
    }),
    "terminal.attach": (msg) => {
      const out = attachTerminal(sink, msg);
      if (!out.ok) log(`terminal attach to ${str(msg.sandbox_id) ?? "?"} by uid ${msg.uid ?? "?"} refused: ${out.reason}`);
      return { ok: true, result: out };
    },
    "terminal.check": (msg) => ({ ok: true, result: checkTerminal(sink, msg) }),
    "terminal.detach": (msg) => ({ ok: true, result: detachTerminal(sink, msg) }),
    commitTurnChild: ({ args = {} }) => {
      const category = str(args.category);
      const subagent = args.subagent === true;
      const effective = inForce();
      const grant = turnGrantFromCatalog(effective, {
        envelope: str(args.envelope),
        egress: args.egress,
        category,
        approval: str(args.approval),
        subagent,
      });
      const identity = identityFromWire(args.identity);
      const parent = str(args.parent_lease_id) || identity.lineage.campaign_id || identity.lineage.lease_id || null;
      const approval_id = str(args.approval_id);
      let approver = gatewayApproves ? str(args.approver) : null;
      let approvalRefused = null;
      if (approval_id) {
        const checked = checkTurnApproval(sink, approval_id, {
          session: identity.session,
          parent,
          envelope: grant.envelope,
          category,
          catalog: effective,
        });
        if (checked.ok) approver = checked.approval.approver;
        else {
          approver = null;
          approvalRefused = checked.reason;
          log(`approval ${approval_id} refused for a turn lease: ${checked.reason}`);
        }
      }
      const result = writers.commitTurnChild(sink, {
        identity,
        envelope: grant.envelope,
        approval: grant.approval,
        approver,
        parent_lease_id: str(args.parent_lease_id),
        egress: grant.egress,
        catalog,
        category,
        plan_digest: str(args.plan_digest),
        subagent,
        ttl_sec: Number.isInteger(args.ttl_sec) && args.ttl_sec > 0 ? args.ttl_sec : null,
        tools: Array.isArray(args.tools) ? args.tools : [],
        succeeds: str(args.succeeds),
        env: callEnv(env, args.env),
      });
      if (approval_id && !approvalRefused && result?.minted && !result.held) {
        sink.spendApprovalOnTurn(approval_id, result.lease.lease_id);
      }
      return { ok: true, result: approvalRefused && result ? { ...result, approval_refused: approvalRefused } : result };
    },
    authorityStatus: ({ args = {} }) => ({
      ok: true,
      result: writers.authorityStatus(sink, { lease_id: str(args.lease_id), tools: Array.isArray(args.tools) ? args.tools : [], env }),
    }),
    currentAuthority: ({ args = {} }) => ({
      ok: true,
      result: writers.currentAuthority(sink, {
        label: str(args.label),
        labels: Array.isArray(args.labels) ? args.labels : [],
        selected: Array.isArray(args.selected) ? args.selected : undefined,
        tools: Array.isArray(args.tools) ? args.tools : [],
      }),
    }),
    outsideAuthority: ({ args = {} }) => ({
      ok: true,
      result: writers.outsideAuthority(sink, {
        turn_id: str(args.turn_id), siblings: Array.isArray(args.siblings) ? args.siblings.filter(str) : [],
        offered: str(args.offered), tool: str(args.tool), tools: Array.isArray(args.tools) ? args.tools : [],
        session: str(args.session), taint_ref: args.taint_ref === null ? null : (str(args.taint_ref) ?? ""), env,
      }),
    }),
    takeOutsideTool: ({ args = {} }) => ({
      ok: true,
      result: takeOutsideTool(sink, { approval_id: str(args.approval_id), session: str(args.session), lease_id: str(args.lease_id) }),
    }),
    webAuthority: ({ args = {} }) => ({
      ok: true,
      result: writers.webAuthority(sink, {
        turn_id: str(args.turn_id), siblings: Array.isArray(args.siblings) ? args.siblings.filter(str) : [],
        tools: Array.isArray(args.tools) ? args.tools : [], env,
      }),
    }),
    stagingAuthority: ({ args }) => ({ ok: true, result: writers.stagingAuthority(sink, args) }),
    recordLeaseDependencies: ({ args = {} }) => ({
      ok: true,
      result: writers.recordLeaseDependencies(sink, {
        lease_id: str(args.lease_id),
        sources: Array.isArray(args.sources) ? args.sources : [],
      }),
    }),
    carryChildren: ({ args = {} }) => ({
      ok: true,
      result: writers.carryChildren(sink, {
        from_lease_id: str(args.from_lease_id),
        to_lease_id: str(args.to_lease_id),
        tools: Array.isArray(args.tools) ? args.tools : [],
        env,
      }),
    }),
    commitCatalogChildren: ({ args = {} }) => {
      const parent = str(args.parent_lease_id);
      // A turn's siblings are minted beside its lease, which the approval names.
      const turn = str(args.turn_lease_id);
      // A catalog child is never wider than the lease it is minted under.
      const parentEnvelope = parent ? sink.leases()?.get(parent)?.envelope ?? null : null;
      // Each approved label mints once, also within one request.
      const spending = new Set();
      const effective = inForce();
      const key = (d) => `${d.approval_id}\0${d.label}`;
      const approved = gatewayApproves
        ? (d) => d.reason === "approved"
        : (d) => {
            if (spending.has(key(d)) || !childApproved(sink, d, turn ?? parent, effective)) return false;
            spending.add(key(d));
            return true;
          };
      const decisions = Array.isArray(args.decisions)
        ? capMintToEnvelope(childGrantsFromCatalog(effective, args.decisions, { approved }), parentEnvelope)
        : null;
      const ids = gatewayLeaseIds && args.leaseIds && typeof args.leaseIds === "object" ? args.leaseIds : null;
      const result = writers.commitCatalogChildren(sink, {
        parent_lease_id: parent,
        decisions,
        maxEnvelope: str(args.maxEnvelope),
        presented_lease_id: str(args.presented_lease_id),
        turn_lease_id: turn,
        leaseIdFor: ids ? (label) => str(ids[label]) : null,
      });
      for (const d of Array.isArray(result) ? result : []) {
        if (d?.mint && d.lease_id && spending.has(key(d))) sink.spendApprovalOnChild(d.approval_id, d.label, d.lease_id);
      }
      return { ok: true, result };
    },
    retireLeaseCone: ({ lease_id, end }) => ({ ok: true, result: writers.retireLeaseCone(sink, str(lease_id), { end: str(end) }) }),
    retireTurnCone: ({ lease_id, keep, over, aside }) => ({
      ok: true,
      result: writers.retireTurnCone(sink, str(lease_id), Array.isArray(keep) ? keep.map(str).filter(Boolean) : [], {
        over: over === true,
        aside: aside === true,
      }),
    }),
    // The start gate's probe receipts; the policies are this process's own.
    commitPolicyProbe: ({ args = {} }) => ({
      ok: true,
      result: writers.commitPolicyProbe(sink, {
        session: str(args.session),
        targets: Array.isArray(args.targets) ? args.targets : [],
        env,
      }),
    }),
    commitPublishExport: ({ row }) => {
      // The export is the output of an admitted run of the writer lease.
      const handle = sink.receiptHandle(str(row?.command_id));
      if (!handle || handle.lease_id !== row?.lease_id || !liveLease(sink, handle.lease_id).ok) {
        return { ok: true, result: { ok: false, reason: "export_not_admitted" } };
      }
      return { ok: true, result: writers.commitPublishExport(sink, row) };
    },
    freezePublishExport: ({ command_id, paths }) => ({
      ok: true,
      result: writers.freezePublishExport(sink, str(command_id), paths),
    }),
    campaignPublishExport: ({ campaign_id, repo }) => ({
      ok: true,
      result: writers.campaignPublishExport(sink, str(campaign_id), str(repo)),
    }),
    commitPublishGrant: ({ grant }) => {
      // A grant is minted for an admitted run of the publish lease.
      const handle = sink.receiptHandle(str(grant?.command_id));
      if (!handle || handle.lease_id !== (grant?.publish_lease_id || grant?.lease_id)) {
        return { ok: true, result: { ok: false, reason: "grant_not_admitted", grant: null } };
      }
      return { ok: true, result: writers.commitPublishGrant(sink, grant) };
    },
    consumePublishGrant: ({ command_id, receipt }) => ({
      ok: true,
      result: writers.consumePublishGrant(sink, str(command_id), receipt ?? null),
    }),
  };

  // A refusal because a catalog row was withdrawn is the broker's to record:
  // a redeem refusal otherwise reaches only this process's log. The helper's
  // reply stays {ok, error}: it refuses a reply with any other field
  // (sandbox-helper/src/broker.rs Reply), so the withdrawal is named here.
  const rowRefused = (check, msg, out) => {
    if (!out.withdrawal) return;
    sink.emit(writers.rowRefusedEvent(check, out.withdrawal, {
      reason: out.reason,
      command_id: str(msg.command_id),
      lease_id: str(msg.lease_id) ?? out.lease_id ?? null,
      ...(str(msg.session) ? { identity: { session: str(msg.session) } } : {}),
    }));
  };

  const helper = {
    health: () => ({ ok: true }),
    "receipt.redeem": (msg) => {
      writers.sweepAuthority(sink, env);
      const out = redeemReceipt(sink, msg, { env, ttlS: receiptTtlS });
      if (!out.ok) {
        log(`receipt ${str(msg.command_id) ?? "?"} refused: ${out.reason}`);
        rowRefused("receipt.redeem", msg, out);
      }
      return out.ok
        ? { ok: true, lease_id: out.lease_id, envelope: out.envelope, policy_digest: out.policy_digest }
        : { ok: false, error: out.reason };
    },
    "harness.redeem": (msg) => {
      writers.sweepAuthority(sink, env);
      const out = redeemHarness(sink, msg, { ttlS: receiptTtlS });
      if (!out.ok) {
        log(`harness receipt ${str(msg.command_id) ?? "?"} refused: ${out.reason}`);
        rowRefused("harness.redeem", msg, out);
      }
      return out.ok ? { ok: true, lease_id: out.lease_id } : { ok: false, error: out.reason };
    },
    "service.redeem": (msg) => {
      writers.sweepAuthority(sink, env);
      const out = redeemService(sink, msg, { env, ttlS: receiptTtlS });
      if (!out.ok) {
        log(`service receipt ${str(msg.command_id) ?? "?"} refused: ${out.reason}`);
        rowRefused("service.redeem", msg, out);
      }
      return out.ok ? { ok: true, lease_id: out.lease_id, policy_digest: out.policy_digest } : { ok: false, error: out.reason };
    },
  };

  // One request at a time: the tip read here is the one the check just used.
  // Each answer is recorded before it is given: a yes the ledger did not
  // take is a no, so no effect runs on a decision that is not on record.
  const checked = (kind, msg, out) => {
    const row = {
      event: "axis.ticket.checked",
      time: Date.now() / 1000,
      check_id: `chk_${randomBytes(12).toString("hex")}`,
      kind,
      stage: kind === "mail" && msg.stage === "hold" ? "hold" : msg.stage === "effect" || kind === "file" || kind === "sql" || kind === "mail" ? "effect" : "issue",
      purpose: str(msg.purpose),
      command_id: str(msg.command_id),
      grant_id: str(msg.grant_id),
      ...(str(msg.approval_id) ? { approval_id: str(msg.approval_id) } : {}),
      ...(kind === "person" ? { lease_id: str(msg.lease_id), server: str(msg.server), uid: out.uid ?? null } : {}),
      ...(out.lease_id !== undefined ? { lease_id: out.lease_id, writer_lease_id: out.writer_lease_id ?? null } : {}),
      ...(out.turn_over?.length ? { turn_over: out.turn_over } : {}),
      ok: out.ok,
      reason: out.reason ?? null,
      ...(out.withdrawal ? { withdrawal: out.withdrawal } : {}),
      // The leases a yes was given on: a fetch or a pull request has no grant to find them by.
      ...(out.ok && out.leases ? { leases: out.leases } : {}),
      ...authorityAt(sink),
    };
    if (!recorded(() => sink.emit(row))) {
      log(`${kind} ${row.command_id ?? row.grant_id ?? "?"}: the decision was not recorded, so it is a refusal`);
      return { ok: false, error: "decision_not_recorded" };
    }
    if (!out.ok) {
      const what = str(msg.command_id) ?? str(msg.approval_id) ?? str(msg.grant_id) ?? str(msg.lease_id) ?? "?";
      log(`${kind} ${str(msg.purpose) ?? str(msg.server) ?? ""} ${what} refused: ${out.reason}`);
      return { ok: false, error: out.reason, check_id: row.check_id, ...(out.withdrawal ? { withdrawal: out.withdrawal } : {}) };
    }
    return { ok: true, check_id: row.check_id, checked_at: row.time, stage: row.stage };
  };

  const proxy = {
    health: () => ({ ok: true }),
    "ticket.check": (msg) => {
      writers.sweepAuthority(sink, env);
      const out = checkTicket(sink, msg);
      const answer = checked("ticket", msg, out);
      return answer.ok ? { ...answer, scope: out.scope } : answer;
    },
    "file.check": (msg) => {
      writers.sweepAuthority(sink, env);
      return checked("file", msg, checkFileGrant(sink, msg));
    },
    "sql.check": (msg) => {
      writers.sweepAuthority(sink, env);
      return checked("sql", msg, checkSqlGrant(sink, msg));
    },
    "mail.check": (msg) => {
      writers.sweepAuthority(sink, env);
      return checked("mail", msg, checkMailGrant(sink, msg));
    },
    "person.check": (msg) => {
      const out = checkPersonLease(sink, msg);
      const answer = checked("person", msg, out);
      return answer.ok ? { ...answer, uid: out.uid } : answer;
    },
  };

  const approverOps = {
    health: () => ({ ok: true }),
    "approval.record": (msg) => {
      const parsed = approvalRecordFromWire(sink, msg, { catalog: inForce() });
      const out = parsed.ok ? sink.recordApproval(parsed.row) : parsed;
      if (!out.ok) {
        log(`approval ${str(msg.approval_id) ?? "?"} not recorded: ${out.reason}`);
        return { ok: false, error: out.reason };
      }
      return { ok: true, approval_id: out.approval.approval_id, expires_at: out.approval.expires_at };
    },
    "row.withdraw": (msg) => {
      if (!catalog) return { ok: false, error: "no_catalog" };
      const out = withdrawRow(sink, msg, { loaded: catalog, authority, production });
      log(out.ok
        ? `row ${out.withdrawal.label} withdrawn (${out.withdrawal.withdrawal_id}) by ${out.withdrawal.approver}${out.replay ? ", replay" : ""}`
        : `row ${str(msg.label) ?? "?"} not withdrawn: ${out.error}`);
      return out;
    },
    "row.restore": (msg) => {
      const out = restoreRow(sink, msg, { production });
      log(out.ok ? `row ${out.withdrawal.label} restored (${out.withdrawal.withdrawal_id})` : `row ${str(msg.label) ?? "?"} not restored: ${out.error}`);
      return out;
    },
    "row.list": () => listWithdrawals(sink),
  };

  const conns = new Set();
  const servers = [];
  const serve = async (path, gid, ops, allowed, name) => {
    if (!path) return;
    const server = net.createServer((socket) => {
      conns.add(socket);
      socket.on("close", () => conns.delete(socket));
      socket.on("error", () => {});
      readLines(socket, (msg) => {
        const id = msg?.id ?? null;
        const op = typeof msg?.op === "string" ? msg.op : "";
        let reply;
        if (!allowed.has(op)) {
          reply = { ok: false, error: "op_not_allowed" };
        } else {
          try {
            reply = ops[op](msg);
          } catch (e) {
            log(`${name} ${op} failed: ${e.message || e}`);
            reply = { ok: false, error: "broker_failed" };
          }
        }
        send(socket, { ...reply, id, ledger_ok: sink.ok() });
      });
    });
    await listen(server, path, gid);
    servers.push(server);
  };

  await serve(gatewaySocket, gatewayGid, gateway, GATEWAY_OPS, "gateway");
  await serve(helperSocket, helperGid, helper, HELPER_OPS, "helper");
  await serve(proxySocket, proxyGid, proxy, PROXY_OPS, "proxy");
  await serve(approverSocket, approverGid, approverOps, APPROVER_OPS, "approver");
  const h = ledger.checkpointer?.health();
  log(
    `broker listening: ledger=${dbPath} gateway=${gatewaySocket} helper=${helperSocket ?? "-"} ` +
      `proxy=${proxySocket ?? "-"} approver=${approverSocket ?? "-"} receipt_ttl=${receiptTtlS}s` +
      (gatewayApproves ? " approvals=gateway-named(dev)" : "") +
      (h ? ` checkpoint=${h.last_seq} witnessed=${h.witnessed_seq} key=${h.key_id}` : " checkpoints=off"),
  );

  return {
    sink,
    checkpointer: ledger.checkpointer,
    close: async () => {
      for (const c of conns) c.destroy();
      await Promise.all(servers.map((s) => new Promise((done) => s.close(() => done()))));
      await ledger.checkpointer?.stop("stop");
      if (process.platform !== "win32") {
        for (const path of [gatewaySocket, helperSocket, proxySocket, approverSocket]) {
          try {
            if (path) unlinkSync(path);
          } catch {
            /* already gone */
          }
        }
      }
      await sink.close();
    },
  };
}

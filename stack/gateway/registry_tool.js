// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The gateway's side of the registry hop (GAS_REGISTRY_HOP=on): the
// install_packages tool. What it may fetch comes from the registry claim on
// one of this turn's leases (a tainted session's is narrowed to the work's
// pinned lockfile); what it changes is the turn's own lease, the one seeded
// with the work's files, where the model's other calls run. It hands
// shared/registry/hop.js what it needs from the gateway: the sandbox's
// interpreter (a probe run), the work's pinned lockfile, the policy
// authority's verdict, the approver, a durable receipt before anything is
// fetched, the turn lease's inbox, the install as a run under the turn lease,
// and the ledger.
//
// Sync-back never brings a .venv to the host, so a turn lease whose directory
// comes into the sandbox from the host's copy (a new lease, a sandbox closed
// idle, a lease after a lost sandbox) has none. Unless GAS_REGISTRY_RESTORE=off,
// before that lease's first call the work's earlier installs run again into
// it: those of this session and, from the ledger, of the work's earlier
// sessions while the work is ACTIVE. Each is the same hop under the leases the
// turn holds now, every check again, from the cache, with the approver never
// asked: what needs approval takes the work's earlier approval of exactly that
// request (the same registry, stage and packages), or is refused and
// recorded, and the model's own install_packages asks for it as before.

import { AsyncLocalStorage } from "node:async_hooks";
import { randomUUID } from "node:crypto";
import { realpathSync } from "node:fs";
import { join, parse as parsePath, resolve } from "node:path";

import { liveLease } from "../broker/checks.js";
import { isLockfileOnly } from "../shared/ingress.js";
import { LEASE_STATE } from "../shared/lease_authority.js";
import { openRepository, pinPath, pinWork, readPin } from "../shared/project_memory.js";
import { createRegistryFetcher } from "../shared/registry/fetch.js";
import { FACTS_COMMAND, parseFacts, runRegistryHop } from "../shared/registry/hop.js";
import { createIndexClient } from "../shared/registry/index_client.js";
import { runNpmHop } from "../shared/registry/npm_hop.js";
import { createQuarantine } from "../shared/registry/quarantine.js";
import { refuse } from "../shared/registry/refusal.js";
import { normalizeName, parseRequirement } from "../shared/registry/requirements.js";
import { ensureLeaseWorkspace } from "../shared/state_namespace.js";
import { conversationsDir, harnessConfigDir, readBinding, workPinPath } from "../shared/work_conversation.js";
import { admissionCwd } from "./tool_plane/admission.js";
import { emitDurable } from "./tool_plane/fallback_sink.js";
import { buildRegistryCallEvent } from "./tool_plane/sqlite_events.js";

const MAX_LOCKFILE = 4 * 1024 * 1024;

export const registryHopOn = (env = {}) => String(env.GAS_REGISTRY_HOP ?? "").trim() === "on";
export const registryRestoreOn = (env = {}) => String(env.GAS_REGISTRY_RESTORE ?? "").trim().toLowerCase() !== "off";

/** What a rebuild asks for to install again what one call's done row
 *  installed: the names the model asked for, each pinned to the version
 *  installed, with `files`, every file the call resolved (each package and
 *  dependency, by version and sha256), which the rebuild takes and nothing
 *  else; or the same lockfile. An npm install also carries the catalog's
 *  prebuilt binaries it used, which the rebuild must find the same. Null
 *  when nothing was. */
export function restoreArgs(rec) {
  const args = installArgs(rec);
  return args && rec.route?.by === "named" && rec.route.label ? { ...args, authority: rec.route.label } : args;
}

// Why an install was not routed to a lease (shared/route.js), for its ecosystem.
const ROUTE_REFUSALS = {
  name_a_row: (eco) => `more than one lease of this turn carries a registry route for ${eco} and none is the least privileged; name one with authority`,
  unknown_row: () => "authority names no row of this catalog",
  ambiguous_row: () => "authority reads as a role_id and is another row's label; give the role_id as a number, or the label of the row you mean",
  row_not_held: (eco) => `this turn holds no lease for that row that carries a registry route for ${eco}`,
};

function installArgs(rec) {
  if (rec?.decision !== "installed") return null;
  const binaries = rec.ecosystem === "npm" && Array.isArray(rec.npm?.prebuilt) ? { prebuilt: rec.npm.prebuilt } : {};
  if (rec.kind === "lockfile") return typeof rec.lockfile === "string" ? { lockfile: rec.lockfile, environment: rec.environment, ...binaries } : null;
  if (rec.ecosystem === "npm") {
    const top = Array.isArray(rec.npm?.top) ? rec.npm.top.filter((t) => typeof t === "string" && t.lastIndexOf("@") > 0) : [];
    return top.length ? { ecosystem: "npm", packages: top, files: Array.isArray(rec.npm.files) ? rec.npm.files : [], ...binaries } : null;
  }
  const versions = new Map((rec.installed ?? []).map((i) => [normalizeName(i.name), i.version]));
  const packages = [];
  for (const spec of rec.requested ?? []) {
    const r = parseRequirement(spec);
    const version = versions.get(r.key);
    if (version) packages.push(`${r.name}${r.extras.length ? `[${r.extras.join(",")}]` : ""}==${version}`);
  }
  if (!packages.length) return null;
  const files = (Array.isArray(rec.resolved) ? rec.resolved : []).map((p) => ({ name: p?.name, version: p?.version, sha256: p?.sha256 }));
  return { packages, environment: rec.environment, files };
}

/** The packages of one approval request, as the approver is shown them. */
const approvalPackages = (items) =>
  items.map((i) => ({ name: i.name, class: i.class ?? "amber", why: i.why ?? null, required_by: i.required_by ?? null }));

/** What a package approval answered: the registry, the stage, and each
 *  package's class, why, what required it, and its name, at the names and
 *  consult stages the project's alone (a rebuild pins the version the
 *  approved request installed), at the others with its version. */
export function packageApprovalKey(registry, stage, packages) {
  const byProject = stage === "names" || stage === "consult";
  const id = (name) => {
    const s = String(name ?? "").trim();
    if (byProject) {
      try {
        return parseRequirement(s).key;
      } catch {
        return s;
      }
    }
    const at = s.indexOf("==");
    return at < 0 ? normalizeName(s) : `${normalizeName(s.slice(0, at))}==${s.slice(at + 2).trim()}`;
  };
  const items = (Array.isArray(packages) ? packages : [])
    .map((p) => JSON.stringify([id(p?.name), p?.class ?? "amber", p?.why ?? null, p?.required_by ?? null]))
    .sort();
  return JSON.stringify([registry ?? null, stage ?? null, items]);
}

export const INSTALL_PACKAGES_DESCRIPTION =
  "Install Python packages into a virtual environment in the workspace, or a package-lock.json's npm packages into node_modules, " +
  "through GAS: GAS resolves and fetches them on the host from the registry the catalog names, checks every file's hash, and " +
  "installs them in the sandbox with no network. For Python, ask for packages by name and version (packages), or for a " +
  "hash-pinned requirements file in the repository (lockfile); for npm, ask for the package-lock.json (lockfile), or for " +
  "packages by name with ecosystem npm (packages: name, name@version or name@range, installed into the workspace's " +
  "node_modules), installed with the Node release the catalog pins, install scripts off unless allowed. Lockfiles are read " +
  "at the commit the work started at. After reading outside content, only the lockfile is taken.";

/** Which of the catalog's registries a request is for: the one it names, else a package-lock.json is npm's and anything else PyPI's. */
export const ecosystemOf = (args) => {
  if (args?.ecosystem != null) return args.ecosystem === "npm" || args.ecosystem === "pypi" ? args.ecosystem : "unknown";
  return typeof args?.lockfile === "string" && /(?:^|\/)package-lock\.json$/.test(args.lockfile) ? "npm" : "pypi";
};

/** The registry cache, beside the ledger and outside the state root, so no sandbox sees it. */
export function registryCacheRoot(auditDb, env = {}) {
  const pin = String(env.GAS_REGISTRY_CACHE || "").trim();
  if (pin) return resolve(pin);
  const db = parsePath(resolve(auditDb || "./audit.db"));
  return join(db.dir, `${db.name}.registry`);
}

export function createRegistryTool({
  env,
  auditDb,
  stateRoot,
  sink,
  fallback,
  identity,
  admission,
  approver,
  isTainted,
  currentTurn,
  taintSummary,
  emitApproval,
  requester = () => null,
  runTool,
  fresh = () => false,
  route = null,
  usable = (leaseId) => liveLease(sink, leaseId, { now: Date.now() / 1000 }).ok,
  fetchImpl = undefined,
  log = () => {},
}) {
  const cacheRoot = registryCacheRoot(auditDb, env);
  const tools = new Map();
  let facts = null;
  const restoreOn = registryRestoreOn(env);
  /** @type {Map<string, object>} the work's installs, oldest first, each as a rebuild asks for it */
  const installs = new Map();
  /** @type {Map<string, object>} the work's package approvals, by packageApprovalKey */
  const approved = new Map();
  /** Turn leases a rebuild was tried for since they last came into the sandbox. */
  const tried = new Set();
  /** Set while a hop runs: its own calls are not rebuilt before. */
  const inHop = new AsyncLocalStorage();
  let restoring = null;
  let historyRead = false;

  const remember = (again) => {
    if (!again) return;
    const key = JSON.stringify(again);
    installs.delete(key);
    installs.set(key, again);
  };

  /** Once the session is bound to its work: what the ledger holds of the
   *  work's earlier sessions, their installs and package approvals. */
  function readHistory() {
    if (historyRead || !identity.lineageBound) return;
    const root = identity.lineage?.campaign_id || identity.lineage?.lease_id;
    if (!root) return;
    historyRead = true;
    const rows = sink.registryHistory?.(root);
    if (!Array.isArray(rows)) {
      log("install_packages (rebuild): the ledger's record of this work's earlier installs could not be read; this session's own are rebuilt");
      return;
    }
    const asked = new Map();
    for (const r of rows) {
      const a = r?.approval;
      if (r?.event === "axis.registry_call") remember(restoreArgs(r.registry));
      else if (r?.event === "axis.approval.pending" && a?.kind === "packages") asked.set(a.approval_id, { ...a, session: r.session });
      else if (r?.event === "axis.approval.decided" && a?.kind === "packages" && a.decision === "approved") {
        const p = asked.get(a.approval_id);
        if (p) approved.set(packageApprovalKey(p.registry, p.stage, p.packages), { approval_id: p.approval_id, approver: a.approver ?? null, session: p.session });
      }
    }
  }

  const record = (rec) => {
    const out = emitDurable({ sqliteSink: sink, fallbackSink: fallback, event: buildRegistryCallEvent(identity, rec) });
    return Boolean(out?.sqliteOk || out?.fallbackOk);
  };

  const live = (lease) =>
    Boolean(lease) && lease.state === LEASE_STATE.ACTIVE && !(lease.expiry && Number(lease.expiry) <= Date.now() / 1000);

  const claimOf = (lease, ecosystem) =>
    (Array.isArray(lease?.egress) ? lease.egress : []).find(
      (e) => e?.audience === "registry" && (ecosystem === null || (e.ecosystem ?? "pypi") === ecosystem),
    );

  /** A live lease of this turn with a registry claim for `ecosystem` (the
   *  turn's own, or one of its catalog leases): with `route`
   *  (shared/route.js), that of the row `authority` names, else the least
   *  privileged. { leaseId, claim, route }, null, or { refused } when no
   *  lease is below the others or `authority` names no row that holds one. */
  function registryLease(ecosystem = null, authority = undefined) {
    if (route) {
      const r = route((c) => (live(c.lease) ? claimOf(c.lease, ecosystem) : null), authority);
      if (!r || r.refused) return r;
      return { leaseId: r.lease_id, claim: r.item, route: r.route };
    }
    const ids = [identity.turnLeaseId, ...(identity.catalogAdmit?.authorities ?? []).filter((a) => a?.mint).map((a) => a.lease_id)];
    for (const id of ids) {
      const lease = id ? sink.leases?.()?.get?.(id) : null;
      if (!live(lease)) continue;
      const claim = claimOf(lease, ecosystem);
      if (claim) return { leaseId: id, claim };
    }
    return null;
  }

  /** The turn's own lease, if it may change the workspace: the install lands there. */
  function turnLease() {
    const id = identity.turnLeaseId;
    const lease = id ? sink.leases?.()?.get?.(id) : null;
    if (!live(lease)) return { reason: "no_turn_lease" };
    if (lease.envelope !== "ExecuteLocal" && lease.envelope !== "WriteCapable") return { reason: "read_only_turn", envelope: lease.envelope ?? null };
    return { leaseId: id };
  }

  function toolsFor(registry) {
    const key = `${registry.slot} ${registry.index} ${registry.file_hosts.join(",")}`;
    if (!tools.has(key)) {
      const fetcher = createRegistryFetcher({ hosts: registry.file_hosts, ...(fetchImpl ? { fetchImpl } : {}) });
      tools.set(key, {
        fetcher,
        index: createIndexClient({ index: registry.index, fetcher, timeoutMs: registry.limits.timeout_ms }),
        quarantine: createQuarantine({ root: join(cacheRoot, registry.slot), fetcher }),
      });
    }
    return tools.get(key);
  }

  /**
   * Pins a work at the commit its checkout came in at, before its first turn
   * (gateway/project_door.js receive): `workdir` is the work-root's directory,
   * which must be the repository's top. A pin already there stays.
   */
  function pinStart(root, workdir) {
    const path = workPinPath(conversationsDir(auditDb, env), root);
    if (!path) return { reason: "no_work" };
    const repo = openRepository(workdir);
    let top = null;
    try {
      top = realpathSync(workdir);
    } catch {
      /* gone */
    }
    if (!repo || repo.root !== top) return { reason: "not_a_repository" };
    const at = pinWork({ workdir, pins: [path], pinWrite: path });
    if (at.reason) log(`registry hop: work ${root} not pinned: ${at.reason}`);
    return at;
  }

  /** A file of the work's repository at the commit the work started at, never the workspace's copy. */
  function readPinned(path) {
    const root = identity.lineage?.campaign_id || identity.lineage?.lease_id;
    const dir = conversationsDir(auditDb, env);
    const bound = root ? readBinding(dir, root) : null;
    const own = bound ? readPin(pinPath(harnessConfigDir(dir, bound.conversation_id))) : null;
    const pin = own ?? (root ? readPin(workPinPath(dir, root)) : null);
    if (!pin) {
      const byName = isTainted() ? "" : "; name the packages to install instead";
      throw refuse("no_pin", `this work has no pinned commit to read the lockfile at: a work is pinned when it starts from a git checkout with the registry hop on${byName}`);
    }
    const repo = openRepository(pin.repository);
    if (!repo || repo.root !== pin.repository || repo.commitOf(pin.commit) !== pin.commit) {
      throw refuse("no_pin", "the work's pinned commit is not in its repository");
    }
    const f = repo.file(pin.commit, path);
    if (!f.bytes) throw refuse("lockfile_missing", `${path} is not a file at the work's pinned commit (${f.reason})`);
    if (f.bytes.length > MAX_LOCKFILE) throw refuse("bad_lockfile", `${path} is larger than ${MAX_LOCKFILE} bytes`);
    return f.bytes.toString("utf8");
  }

  /** The policy authority on the request, before anything is fetched. An alert holds it. */
  async function consult(command) {
    const call = identity.forCall();
    const judged = await admission.judge({ command, identity: call, trace: null, cwd: admissionCwd(stateRoot, call) });
    const e = judged?.admissionEngine;
    if (!e) return { verdict: "admit", engine: null };
    const base = { engine: e.name ?? null, reason: e.reason ?? null, rule_ids: e.rule_ids ?? [] };
    if (!e.reachable) return { ...base, verdict: "refuse", reason: "guard_unavailable" };
    if (e.verdict === "refuse") return { ...base, verdict: "refuse" };
    if (e.verdict === "require_approval" || base.rule_ids.length) return { ...base, verdict: "hold" };
    return { ...base, verdict: "admit" };
  }

  async function approve({ stage, items }, registry) {
    if (!approver) return { decision: "unavailable", reason: "no approver is configured" };
    const approval = {
      approval_id: randomUUID(),
      kind: "packages",
      session: identity.session,
      turn: currentTurn(),
      registry: registry.slot,
      stage,
      packages: approvalPackages(items),
      requester: requester(),
      taint: taintSummary(identity.taint),
      requested_at: Date.now() / 1000,
    };
    emitApproval("pending", approval);
    const d = await approver.request(approval);
    emitApproval("decided", {
      approval_id: approval.approval_id,
      kind: "packages",
      stage,
      decision: d.decision,
      approver: d.approver ?? null,
      reason: d.reason ?? null,
      latency_ms: Math.round(((d.decided_at ?? Date.now() / 1000) - approval.requested_at) * 1000),
    });
    if (d.decision === "approved") {
      approved.set(packageApprovalKey(registry.slot, stage, approval.packages), {
        approval_id: approval.approval_id,
        approver: d.approver ?? null,
        session: identity.session,
      });
    }
    return d;
  }

  /** A rebuild's approval: the work's earlier approval of exactly this
   *  request, recorded as carried, or a refusal. Nobody is asked. */
  function carried({ stage, items }, registry) {
    const packages = approvalPackages(items);
    const hit = approved.get(packageApprovalKey(registry.slot, stage, packages));
    if (!hit) {
      throw refuse("restore_needs_approval", `a rebuild asks nobody, and no approval of this work matches these: ${items.map((i) => i.name).join(", ")}`);
    }
    emitApproval("carried", {
      approval_id: hit.approval_id,
      kind: "packages",
      from_session: hit.session,
      turn: currentTurn(),
      registry: registry.slot,
      stage,
      packages,
      lease_id: identity.turnLeaseId,
    });
    return { decision: "approved", approver: hit.approver };
  }

  // Both run under the turn's own lease: no authority and no lease channel named.
  async function guestFacts(harness) {
    if (facts) return facts;
    const out = await runTool(FACTS_COMMAND, undefined, harness);
    const got = out.ran && out.result?.code === 0 ? parseFacts(out.result.stdoutRaw ?? out.result.stdout) : null;
    if (got) facts = got;
    return got;
  }

  async function install(command, harness) {
    const out = await runTool(command, undefined, harness);
    if (!out.ran) return { blocked: String(out.mcpText || "").trim() || "the install did not run" };
    return {
      code: out.result?.code ?? null,
      stdout: out.result?.stdoutRaw ?? out.result?.stdout ?? "",
      stderr: out.result?.stderrRaw ?? out.result?.stderr ?? "",
    };
  }

  /** One install_packages call. Returns the text the model reads. */
  async function installPackages(args, harness = null) {
    await restore(harness);
    const out = await inHop.run(true, () => hop(args, harness));
    remember(restoreArgs(out.record));
    return out.text;
  }

  /** The hop under the leases this turn holds: { text, record }, the record
   *  (as its done row) null when refused before the hop. A rebuild
   *  (`restore`) asks nobody and is marked so in the ledger. */
  async function hop({ authority, ...args }, harness, { restore = false } = {}) {
    const mark = restore ? { restore: true } : {};
    const ecosystem = ecosystemOf(args);
    const found = registryLease(ecosystem, authority);
    if (found?.refused) {
      record({ stage: "done", ...mark, decision: "refused", reason: found.refused, ecosystem, tainted: Boolean(isTainted()) });
      return { text: `[blocked] install_packages refused: ${ROUTE_REFUSALS[found.refused]?.(ecosystem) ?? found.refused}\n`, record: null };
    }
    if (!found) {
      record({ stage: "done", ...mark, decision: "refused", reason: "no_registry_lease", ecosystem, tainted: Boolean(isTainted()) });
      return { text: `[blocked] install_packages refused: no lease this turn carries a registry route for ${ecosystem} (the catalog's ${ecosystem} registry row was not admitted for this request)\n`, record: null };
    }
    const turn = turnLease();
    if (!turn.leaseId) {
      record({ stage: "done", ...mark, decision: "refused", reason: turn.reason, lease_id: found.leaseId, tainted: Boolean(isTainted()) });
      const text = turn.reason === "read_only_turn"
        ? `[blocked] install_packages refused: this turn is ${turn.envelope ?? "ReadOnly"}, and an install changes the workspace\n`
        : "[blocked] install_packages refused: this turn has no lease to install under\n";
      return { text, record: null };
    }
    const registry = found.claim;
    const where = { lease_id: found.leaseId, turn_lease_id: turn.leaseId, ...(found.route ? { route: found.route } : {}), ...mark };
    const done = (rec) => ({ stage: "done", ...where, ...(rec.kind === "lockfile" ? { lockfile: args.lockfile } : {}), ...rec });
    const { fetcher, index, quarantine } = toolsFor(registry);
    const run = (registry.ecosystem ?? "pypi") === "npm" ? runNpmHop : runRegistryHop;
    // An approval can wait for minutes: a lease revoked or expired meanwhile,
    // or any lease above it, one whose work was stopped, or one set aside for
    // a later turn, stops the hop before it fetches and again before
    // anything reaches the turn's workspace.
    const stillLive = () => {
      for (const id of new Set([found.leaseId, turn.leaseId])) {
        if (!usable(id)) {
          throw refuse("lease_revoked", "a lease this install runs under ended, was revoked or expired while it waited, or holds work from a lease that was stopped, so nothing is fetched or delivered");
        }
      }
    };
    const { files, prebuilt, ...request } = args;
    const out = await run(request, {
      ...(restore && request.packages ? { exact: files ?? null } : {}),
      ...(restore && Array.isArray(prebuilt) ? { exactPrebuilt: prebuilt } : {}),
      registry,
      fetcher,
      scope: isLockfileOnly(registry) ? "lockfile" : "full",
      tainted: Boolean(isTainted()),
      guest: () => guestFacts(harness),
      readLockfile: async (path) => readPinned(path),
      index,
      quarantine,
      consult,
      approve: restore ? async (request) => carried(request, registry) : (request) => approve(request, registry),
      stillLive,
      receipt: async (summary) => {
        stillLive();
        const id = randomUUID();
        if (!record({ stage: "receipt", receipt: id, ...where, ...summary })) {
          throw refuse("audit_unavailable", "the receipt could not be recorded, so nothing is fetched");
        }
        return { id };
      },
      dropDir: (id) => (stillLive(), { host: join(ensureLeaseWorkspace(stateRoot, turn.leaseId), "inbox", "registry", id), guest: `inbox/registry/${id}` }),
      install: (command) => install(command, harness),
      record: (rec) => record(done(rec)),
    });
    log(`install_packages${restore ? " (rebuild)" : ""}: ${out.record.decision}${out.record.reason ? ` (${out.record.reason})` : ""}`);
    return { text: out.text, record: done(out.record) };
  }

  /**
   * Before a call: when the turn's lease comes into the sandbox from the
   * host's copy on it (`fresh(leaseId)`), the work's earlier installs run
   * again into it, once until the lease leaves the sandbox. Calls that arrive
   * meanwhile wait; a hop's own calls go straight through.
   */
  function restore(harness = null) {
    if (!restoreOn || inHop.getStore()) return null;
    readHistory();
    if (!installs.size) return null;
    if (restoring) return restoring;
    const leaseId = identity.turnLeaseId;
    if (!leaseId || tried.has(leaseId) || !fresh(leaseId)) return null;
    tried.add(leaseId);
    // A turn that cannot install has nothing to rebuild into. Each install
    // is routed for its own ecosystem (and row, when it named one): one that
    // cannot be routed is refused on its own and the others still run.
    if (!turnLease().leaseId) return null;
    const routable = (args) => {
      const found = registryLease(ecosystemOf(args), args.authority);
      return Boolean(found) && !found.refused;
    };
    if (![...installs.values()].some(routable)) return null;
    restoring = inHop
      .run(true, async () => {
        for (const args of [...installs.values()]) await hop(args, harness, { restore: true });
      })
      .catch((e) => log(`install_packages (rebuild): ${e.message || e}`))
      .finally(() => {
        restoring = null;
      });
    return restoring;
  }

  /** `leaseId` left the sandbox: its next import comes from the host's copy again. */
  function released(leaseId) {
    tried.delete(leaseId);
  }

  return { installPackages, restore, released, pinStart };
}

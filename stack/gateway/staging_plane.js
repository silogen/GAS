// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// GAS_TURN_STAGING=on: a turn's leases share one staging copy of the work
// (shared/turn_staging.js), and only a release moves the work's head.
//
// Before each call on a lease of the turn, the lease is brought up to the
// staging: what the staging changed since the lease's copy was last brought
// up is written into it. A lease the host holds (host AXIS, or one whose next
// call brings its directory in from the host's copy) is written on the host.
// One live in the session's sandbox gets the files and a manifest in its
// inbox/staging/<n>/, the gateway's own part of the lease, and a fixed
// program (STAGING_APPLY_SCRIPT, python3 in isolated mode) runs there as a
// call of that lease, as the file tools' program does. A ReadOnly lease
// cannot run it: it leaves the sandbox (synced back), is written on the
// host, and comes in again at its call. A lease that cannot be brought up
// does not run the call (staging_not_brought_up).
//
// Before anything is written into a lease's copy, the writer records that the
// lease depends on each lease whose unreleased work the staging holds
// (`depend`, tool_plane/broker.js recordLeaseDependencies; the commits that
// wrote each changed path name them). Once one of those is stopped, not ended
// with its turn, the broker refuses every call, redeem, push and release of
// the lease (dependency_not_active). A source that is already stopped, or a
// dependency that cannot be recorded, writes nothing and runs nothing.
//
// After each call on a lease of a `publish` row (a lease with no row counts
// as publish), its copy is synced back and what it changed commits into the
// staging (turn_staging.js commit). The model is told what committed, or
// which files were refused and why.
//
// After each call on a lease of a `local` row, its copy is synced back and
// what it changed in the files it was brought up to is written back to
// those versions, the same way as a bring-up; its versions are kept as a
// backup. Files it made that the staging does not hold stay in the lease.
// `restore` puts a backup into the turn's staging under a publish row; the
// developer exports one at the session door.
//
// A staging stays open for the rest of its session: a later turn carries on
// what an earlier one left unreleased. The session's end parks it when it
// holds changes no release took. `adopt` takes a parked staging on, and the
// first call of a session that finds one says so; the developer releases or
// discards one at the session door.
//
// A marked staging's release, or any release while the session is tainted,
// goes to the approver (`askRelease`), by the agent or the developer alike:
// the release answers awaiting_approval at once, and the approver service
// shows the staging's changes to the head it started from (work_changes.js
// manifestChanges) to the session's developer (gas-ask) and its approvers,
// approved by their digest. The decision applies when it
// arrives: approved, the changes land if the staging still holds exactly
// them (turn_staging.js release); denied or expired, the staging is kept,
// still marked. The agent's next tool result says how its release went
// (tell); the session door's status shows each staging's.
//
// An approver's hold (holdReleases, `gas-approve hold`) sends every release
// of the work to the approver while the agent keeps working, with nothing
// else narrowed. Only an approver decides such a release, by its digest as
// above: one asked before the hold, or approved by the developer, lands
// nothing (held). Lifting the hold (unholdReleases) lands nothing by itself;
// what waits still waits for its decision.
//
// A pull's kept files are diverged (kept): the door's status lists them.
//
// Each step is recorded: axis.staging.{head, bring_up, commit,
// commit_refused, undo, restore, restore_refused, release, release_held,
// release_refused, park, adopt, discard, export, hold, unhold}, with counts
// and digests of paths, never names or content. A commit and a restore name
// their commit and, per path digest, the commit they replace; a release, per
// path digest, the commit that wrote it.

import { createHash, randomUUID } from "node:crypto";
import { copyFileSync, lstatSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { canonicalJson } from "../shared/canonical_json.js";
import { DEPENDENCY_LIMIT_WHY } from "../shared/lease_authority.js";
import { workspacePath } from "../shared/state_namespace.js";
import { changedPaths, createStagingStore, pathsDigest, scanSelected } from "../shared/turn_staging.js";
import { COMMAND_MAX_BYTES, PYTHON } from "./tool_plane/file_tools.js";
import { AUTO_CHECK } from "./exit_check.js";
import { manifestChanges } from "./work_changes.js";

// It must hold no single quote: it is passed in one.
export const STAGING_APPLY_SCRIPT = `import json,os,re,sys
d=sys.argv[1]
if not re.fullmatch("inbox/staging/[0-9a-z-]+",d):
    sys.exit("gas staging apply: not a staging directory")
root=os.getcwd()
with open(os.path.join(d,"manifest.json"),"rb") as f:
    m=json.load(f)
def target(p):
    parts=p.split("/")
    if not p or p.startswith("/") or chr(92) in p or chr(0) in p or any(x in ("",".","..") for x in parts):
        sys.exit("gas staging apply: not a relative path: "+p)
    cur=root
    for x in parts[:-1]:
        cur=os.path.join(cur,x)
        if os.path.islink(cur) or (os.path.lexists(cur) and not os.path.isdir(cur)):
            sys.exit("gas staging apply: a parent is not a directory: "+p)
        if not os.path.lexists(cur):
            os.mkdir(cur)
    return os.path.join(cur,parts[-1])
n=0
for p in m["deletes"]:
    t=target(p)
    if os.path.lexists(t) and (os.path.islink(t) or not os.path.isdir(t)):
        os.unlink(t)
        n+=1
for w in m["writes"]:
    o=w["object"]
    if not re.fullmatch("[0-9a-f]{64}",o):
        sys.exit("gas staging apply: not an object name")
    t=target(w["path"])
    if os.path.isdir(t) and not os.path.islink(t):
        try:
            os.rmdir(t)
        except OSError:
            sys.exit("gas staging apply: a directory is in the way: "+w["path"])
    tmp=t+".gas-apply"
    if os.path.lexists(tmp):
        os.unlink(tmp)
    fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_NOFOLLOW",0),0o644)
    with open(os.path.join(d,"files",o),"rb") as src, os.fdopen(fd,"wb") as dst:
        while True:
            b=src.read(1048576)
            if not b:
                break
            dst.write(b)
    os.chmod(tmp,0o755 if w["exec"] else 0o644)
    os.replace(tmp,t)
    n+=1
print(json.dumps({"applied":n}))
`;

/** The run call that applies inbox/staging/<n> in the lease's directory. */
export function stagingApplySpec(dirRel, plan) {
  const command = `${PYTHON} -I -S -B -c '${STAGING_APPLY_SCRIPT}' ${dirRel}`;
  if (Buffer.byteLength(command, "utf8") > COMMAND_MAX_BYTES) throw new Error("the apply program does not fit in one command");
  const shell = `gas staging apply ${dirRel}`;
  return {
    command,
    tool: "staging_apply",
    shell,
    argvRedacted: ["gas", "staging", "apply", dirRel, `writes=${plan.writes.length}`, `deletes=${plan.deletes.length}`],
    admission: { tool: "staging_apply", input: { dir: dirRel, writes: plan.writes.length, deletes: plan.deletes.length }, command: shell },
    stagingApply: true,
  };
}

const RELEASE_TEXT = {
  released: (r) =>
    `released: ${r.files.length} file(s) are now the work's head (generation ${r.generation}). The developer can pull them.`,
  nothing_to_release: () => "nothing_to_release: this turn's staging holds no change the head lacks.",
  stale_base: (r) =>
    `stale_base: the head moved on (generation ${r.generation}) since this turn's staging started: ${list(r.files)} came in from it. ` +
    "Your leases get them at their next call. Check your work again (run the tests), then call release again.",
  conflict: (r) =>
    `conflict: ${list(r.files)} changed both in this turn's staging and on the head since (generation ${r.generation}). ` +
    "Nothing was released, and the staging is kept. Tell the developer which files conflict; they can discard it at the session door.",
  awaiting_approval: (r) =>
    `awaiting_approval: ${heldWhy(r)}, so this release of ${r.files.length} file(s) waits for ${r.held ? "an approver" : "the developer or an approver"} (approval ${r.approval_id}), ` +
    "who is shown its changes. Nothing is in the developer's project yet: " +
    (r.held
      ? "tell them it waits for an approver. "
      : "tell them it waits for their approval (" +
        (r.at_door ? `session_door.mjs project show ${r.staging_id}, then project approve ${r.staging_id} DIGEST` : `gas-ask show ${r.approval_id}`) +
        "). ") +
    "Do not change this staging while it waits: a change makes the approval stale. A later tool result says how it was decided.",
  no_approver: (r) => `release_refused: ${heldWhy(r)}, so this release needs an approver, and this gateway has none. Nothing was released; tell the developer.`,
  changes_unread: (r) => `release_refused: ${heldWhy(r)}, so this release needs an approver, and its changes could not be compared for them (${r.why}). Nothing was released.`,
  missing_content: (r) => `release_refused: the staging's copy of ${list(r.files)} is gone. Nothing was released.`,
  no_staging: () => "nothing_to_release: this turn has no staging.",
  lease_revoked: (r, by) =>
    r.not_live === "source"
      ? "release_refused: lease_revoked: the authority for a staged version could not be verified. Nothing was released, and the staging is kept. Tell the developer."
      : r.not_live === "work"
      ? "release_refused: lease_revoked: the work's authority ended (an approver's stop revokes it), so nothing it staged lands. " +
        (by === "developer"
          ? "Discarding it (session_door.mjs project discard ID) is the only way to clear it."
          : "Nothing was released. Do not call release again: tell the developer.")
      : "release_refused: lease_revoked: this turn's lease is no longer live, so it cannot release. Nothing was released, and the staging is kept: " +
        "the developer can release or discard it at the session door. Do not call release again: tell the developer.",
  row_withdrawn: (r) =>
    `release_refused: row_withdrawn: an operator withdrew the catalog row ${r.withdrawal?.label ?? "?"} (withdrawal ${r.withdrawal?.withdrawal_id ?? "?"}) ` +
    `that ${r.not_live === "turn" ? "this turn's lease" : "a staged version"} was granted under, for every session. Nothing was released, and the staging is kept. ` +
    "Do not call release again: tell the developer.",
};

const decider = (e) => `${e.decided_role === "requester" || e.decided_role === "developer" ? "the developer" : "the approver"} ${e.decided_by ?? "?"}`;

const heldWhy = (r) =>
  r.held
    ? "an approver put this work's releases on hold"
    : r.marked
      ? "this staging was changed while the session had read outside content"
      : "the session read outside content";

/** What the agent is told once its held release is decided. */
const DECIDED_TEXT = {
  released: (r, e) =>
    `${decider(e)} approved release ${e.approval_id}: ${r.files.length} file(s) are now the work's head (generation ${r.generation}). ` +
    (r.cleared_taint ? "That also cleared the session's taint, until outside content taints it again. " : "") +
    "Tell the developer they can pull them.",
  denied: (r, e) =>
    `${decider(e)} denied release ${e.approval_id}: nothing was released, and the staging is kept. Tell the developer.`,
  expired: (r, e) => `nobody decided release ${e.approval_id} in time: nothing was released, and the staging is kept. Tell the developer.`,
  unavailable: (r, e) =>
    `the approver could not be reached for release ${e.approval_id}: nothing was released, and the staging is kept. Tell the developer.`,
  approval_stale: (r, e) =>
    `release ${e.approval_id} was approved, but the staging changed after the approver was shown it (approval_stale): nothing was released. ` +
    "Call release again to ask for its changes as they are now.",
  conflict: (r, e) =>
    `release ${e.approval_id} was approved, but ${list(r.files)} changed on the head since (generation ${r.generation}): nothing was released, ` +
    "and the staging is kept. Tell the developer which files conflict.",
  no_staging: (r, e) => `release ${e.approval_id} was decided, but its staging was discarded meanwhile: nothing was released.`,
  decision_stale: (r, e) =>
    `release ${e.approval_id} was approved, but ${r.changed === "taint" ? "the session's taint" : "the approver rule of the rows that committed into it"} changed after it was asked ` +
    "(decision_stale): nothing was released. Call release again to ask for it as things are now.",
  lease_revoked: (r, e) =>
    `release ${e.approval_id} was approved, but ${r.not_live === "source" ? "a staged version no longer has verified authority" : r.not_live === "work" ? "the work's authority ended meanwhile" : "this turn's lease is no longer live"}: ` +
    "nothing was released, and the staging is kept. Tell the developer.",
  row_withdrawn: (r, e) =>
    `release ${e.approval_id} was approved, but an operator withdrew the catalog row ${r.withdrawal?.label ?? "?"} (withdrawal ${r.withdrawal?.withdrawal_id ?? "?"}) ` +
    "it depends on: nothing was released, and the staging is kept. Tell the developer.",
  held: (r, e) =>
    `${decider(e)} approved release ${e.approval_id}, but this work's releases are on hold, and only an approver's approval under that hold lands one (held): ` +
    "nothing was released, and the staging is kept. Call release again to ask an approver.",
};

// A ledger record names at most this many files one by one.
const LISTED = 200;

/** [{ path, commit }] as the ledger keeps it: each path by its digest. */
function byCommit(pairs) {
  const listed = pairs.slice(0, LISTED).map((p) => ({ path: pathsDigest([p.path]), commit: p.commit }));
  return pairs.length > LISTED ? { listed, unlisted: pairs.length - LISTED } : { listed };
}

/** The most a backup export at the session door carries. */
const EXPORT_MAX_BYTES = 32 * 1024 * 1024;

function list(files, max = 10) {
  const shown = files.slice(0, max).join(", ");
  return files.length > max ? `${shown} and ${files.length - max} more` : shown;
}

export const STAGING_INSTRUCTIONS =
  "GAS keeps this turn's file changes in a staging copy. Changes made under a publish row commit to it after each call. " +
  "They reach the developer only when you call release. Before your final answer, if you changed files the developer " +
  "should get, call release and report what it returned (released, nothing_to_release, stale_base, conflict or " +
  "awaiting_approval, which is not released yet). " +
  "If a call says a commit was refused, say so too. Changes made under a local row are undone after each call; " +
  "GAS keeps them as a backup, and restore puts one into the staging under a publish row. " +
  "What you leave unreleased carries on into your next turn in this session.";

/**
 * @param {{
 *   stateRoot: string,
 *   session: string,
 *   workRoot: () => string | null,
 *   currentTurn: () => number,
 *   executor?: { holds?: Function, fresh?: Function, syncLease?: Function, release?: Function } | null,
 *   leaseInfo: (leaseId: string) => ({ project: "local"|"publish", envelope: string|null, label: string|null } | null),
 *   taint?: () => object | null,
 *   publishRows?: () => string[],
 *   runApply: (leaseId: string, spec: object) => Promise<object>,
 *   authority: (args: object) => object | null,
 *   depend?: (args: { lease_id: string, sources: { lease_id: string, commits: string[] }[] }) => object | null,
 *   startedFrom?: (leaseId: string) => string | null | undefined,
 *   askRelease?: ((ask: object, apply: (d: object) => object) => Promise<{ approval_id: string } | null>) | null,
 *   onApproved?: (entry: object) => { cleared: boolean } | null,
 *   developerDecides?: boolean,
 *   autoCheck?: ((ask: { staging_id: string, by: string, changes: object }) => Promise<{ pass: boolean, why?: string, record: object } | null>) | null,
 *   record?: (kind: string, fields: object) => void,
 *   log?: (...a: unknown[]) => void,
 * }} opts
 *   authority: synchronous writer check of the work, caller and sources;
 *   returns the effective rule, and for publication fences the exact
 *   version against concurrent stops. Without it no work can land.
 *   depend: records, before a bring-up writes, that the lease depends on the
 *   leases whose work it receives; { ok } or { ok: false, reason,
 *   dependency }. Without it no lease receives another lease's work.
 *   startedFrom: the lease whose files a lease's copy started as, null for
 *   the work-root's, undefined when not known (workspace_seed.js).
 *   askRelease: sends a held release to the approver (`ask`: staging_id, by,
 *   turn, session, base_generation, generation, marked, mark, rows,
 *   approver_rule, changes) and calls `apply` with the decision when it
 *   comes; null when no approver. rows: the catalog rows whose leases
 *   committed into the staging.
 *   onApproved: called once an approved release landed, with its entry
 *   (approval_id, digest, decided_by, decided_role); what it returns says
 *   whether it cleared the session's taint.
 *   developerDecides (GAS_PROFILE=dev): a held release also waits for the
 *   session's developer at the session door (showRelease, decideRelease),
 *   with an approver or without one, where it would be refused no_approver.
 *   autoCheck (the catalog's tainted_exits auto_check, exit_check.js): GAS's
 *   own checks on a held release's changes before anyone is asked, except
 *   under an approver's hold or for a row that keeps its approvals to
 *   approvers. A pass lands it as an approval would, recorded with
 *   approved_role auto_check, and calls no onApproved: it clears no taint.
 *   What does not pass is asked as before, but shown since the generation a
 *   person last saw (changes.base_generation), so the passes are in it. A
 *   person's approval shown less than the head holds when it lands calls no
 *   onApproved either.
 */
export function createStagingPlane({
  stateRoot,
  session,
  workRoot,
  currentTurn,
  executor = null,
  leaseInfo,
  taint = () => null,
  publishRows = () => [],
  runApply,
  authority = null,
  depend = null,
  startedFrom = () => undefined,
  askRelease = null,
  onApproved = () => null,
  developerDecides = false,
  autoCheck = null,
  record = () => {},
  log = () => {},
}) {
  const check = (args) => {
    try {
      return authority?.(args) ?? { ok: false, not_live: "work" };
    } catch (e) {
      log(`staging: checking authority failed: ${e.message || e}`);
      return { ok: false, not_live: "work" };
    }
  };
  const recordDependencies = (args) => {
    try {
      const d = depend?.(args);
      return typeof d?.ok === "boolean" ? d : { ok: false, reason: "no_dependency_writer", dependency: null };
    } catch (e) {
      log(`staging: recording dependencies failed: ${e.message || e}`);
      return { ok: false, reason: "no_dependency_writer", dependency: null };
    }
  };
  const root = `${stateRoot}.staging`;
  const stores = new Map();
  const caches = new Map();
  // The open staging of this session, by work: { id, turn }.
  const current = new Map();
  // Works whose parked stagings this session has told the model about, and
  // the line it is told at its next call.
  const toldParked = new Set();
  let parkedNote = null;
  // Each staging's latest held release, by staging id: { approval_id, set,
  // digest, by, state, decided_by, decided_role, decided_at, at }.
  const asks = new Map();
  // What the agent has not been told yet of its held releases.
  const notes = [];
  let applied = 0;
  // This process's mark on a lease whose call is running, and how many are,
  // by lease: a mark from another process is a call never followed up.
  const callToken = randomUUID();
  const running = new Map();

  function storeOf(work) {
    let s = stores.get(work);
    if (!s) {
      s = createStagingStore({ root, work });
      stores.set(work, s);
    }
    return s;
  }

  const cacheOf = (leaseId) => {
    let c = caches.get(leaseId);
    if (!c) {
      c = new Map();
      caches.set(leaseId, c);
    }
    return c;
  };

  function emit(kind, fields) {
    try {
      record(kind, fields);
    } catch (e) {
      log(`staging: recording ${kind} failed: ${e.message || e}`);
    }
  }

  /** The open staging of this turn, opened from the head when it has none. */
  function openStaging(store) {
    const turn = currentTurn();
    const cur = current.get(store.work);
    const state = cur ? store.get(cur.id) : null;
    if (state && !state.parked) return state;
    const opened = store.open({ session, turn });
    current.set(store.work, { id: opened.id, turn });
    if (!toldParked.has(store.work)) {
      toldParked.add(store.work);
      const parked = parkedOf(store);
      if (parked.length) parkedNote = `\n[staging] ${parkedText(store, parked)}\n`;
    }
    return opened;
  }

  const parkedOf = (store) => store.list().filter((s) => s.parked);

  function parkedText(store, parked) {
    const latest = parked.at(-1);
    const files = store.changes(latest);
    const more = parked.length > 1 ? ` (the latest of ${parked.length})` : "";
    return (
      `an earlier session left staging ${latest.id}${more} unreleased, with ${files.length} file(s): ${list(files)}. ` +
      "Call adopt to take it on before this turn changes files (adopt is refused once this turn's staging holds changes), " +
      "or tell the developer, who can release or discard it at the session door."
    );
  }

  async function synced(leaseId) {
    if (!executor?.holds?.(leaseId) || !executor.syncLease) return { ok: true };
    return executor.syncLease(leaseId);
  }

  function writeInbox(store, dir, plan) {
    const inbox = join(dir, "inbox");
    for (const p of [inbox, join(inbox, "staging")]) {
      let st = null;
      try {
        st = lstatSync(p);
      } catch (e) {
        if (e.code !== "ENOENT") throw e;
      }
      if (st && !st.isDirectory()) throw new Error(`${p} is not a directory`);
    }
    const staging = join(inbox, "staging");
    rmSync(staging, { recursive: true, force: true });
    applied += 1;
    const name = `${Date.now().toString(36)}-${applied}`;
    const at = join(staging, name);
    mkdirSync(join(at, "files"), { recursive: true });
    for (const w of plan.writes) {
      const dst = join(at, "files", w.sha256);
      try {
        lstatSync(dst);
      } catch {
        copyFileSync(store.objectPath(w.sha256), dst);
      }
    }
    const manifest = {
      writes: plan.writes.map((w) => ({ path: w.path, object: w.sha256, exec: Boolean(w.exec) })),
      deletes: plan.deletes,
    };
    writeFileSync(join(at, "manifest.json"), `${JSON.stringify(manifest)}\n`, { mode: 0o644 });
    return `inbox/staging/${name}`;
  }

  /** Writes `plan` into the lease's copy: on the host when the sandbox does
   *  not hold it, else through its inbox and the apply program. A live
   *  ReadOnly lease leaves the sandbox first. Returns { via } or { why }. */
  async function writePlan(leaseId, info, store, dir, plan) {
    let via = "host";
    if (executor && executor.fresh && !executor.fresh(leaseId)) {
      if ((info.envelope ?? "ReadOnly") === "ReadOnly") {
        await executor.release(leaseId, { reason: "staging" });
        if (!executor.fresh(leaseId)) return { why: "the lease did not leave the sandbox" };
      } else {
        via = "inbox";
      }
    }
    if (via === "host") {
      // A lease of a work that held nothing was given no directory by its seed.
      mkdirSync(dir, { recursive: true });
      store.applyTo(dir, plan);
      return { via };
    }
    const rel = writeInbox(store, dir, plan);
    const out = await runApply(leaseId, stagingApplySpec(rel, plan));
    if (!out?.ran || out.result?.code !== 0) {
      const why = out?.ran ? `the apply program exited ${out.result?.code}` : String(out?.mcpText || "the apply program did not run").trim();
      return { why: why.slice(0, 300) };
    }
    return { via };
  }

  /** The other leases whose unreleased work `state` holds, each with the
   *  commits of theirs it holds; null when a change names no lease. */
  function workSources(store, state, leaseId) {
    const { sources, unattributed } = store.stagedBy(state);
    if (unattributed.length) return null;
    const commits = new Map(sources.filter((s) => s.lease_id !== leaseId).map((s) => [s.lease_id, new Set()]));
    for (const rel of store.changes(state)) {
      const id = state.wrote[rel];
      const by = state.committed_by[id];
      for (const c of by.backup ? [by, by.backup] : [by]) commits.get(c.lease_id)?.add(id);
    }
    return [...commits].map(([lease_id, ids]) => ({ lease_id, commits: [...ids].sort() }));
  }

  /**
   * Brings `leaseId` up to its turn's staging. Null when it was brought up
   * or has no part in it; { refused, why } when the call must not run.
   */
  async function beforeCall(leaseId) {
    const work = workRoot();
    const info = work ? leaseInfo(leaseId) : null;
    const dir = info ? workspacePath(stateRoot, leaseId) : null;
    if (!dir) return null;
    const store = storeOf(work);
    const refuse = (why) => {
      log(`staging: ${leaseId} not brought up: ${why}`);
      emit("bring_up", { lease_id: leaseId, refused: why });
      return { refused: "staging_not_brought_up", why: `this lease's copy of the work could not be brought up to this turn's staging (${why})` };
    };
    try {
      if (!store.head()) {
        const s = await synced(leaseId);
        if (!s.ok) return refuse(s.reason || "sync_failed");
        // The work-root's own copy is what the developer brought in.
        const held = Object.keys(await scanSelected(workspacePath(stateRoot, work)));
        const head = store.initHead(dir, { held, from: leaseId === work ? null : startedFrom(leaseId) });
        emit("head", { lease_id: leaseId, generation: head.generation, files: Object.keys(head.files).length, digest: pathsDigest(Object.keys(head.files)) });
      }
      const state = openStaging(store);
      // Before this lease's copy holds anything of another lease's: an undo
      // below puts back staging versions it was brought up to.
      const sources = workSources(store, state, leaseId);
      if (!sources) return refuse("a change in the staging names no lease that made it");
      if (sources.length) {
        const d = recordDependencies({ lease_id: leaseId, sources });
        if (!d.ok) {
          const reason = d.reason || "dependency_not_recorded";
          log(`staging: ${leaseId} not brought up: ${reason}${d.dependency ? ` (${d.dependency})` : ""}`);
          emit("bring_up", { lease_id: leaseId, refused: reason, ...(d.dependency ? { dependency: d.dependency } : {}) });
          return reason === "dependency_not_active"
            ? { refused: reason, dependency: d.dependency, why: `this turn's staging holds work of lease ${d.dependency}, which was stopped` }
            : { refused: "staging_not_brought_up", why: reason === "dependency_limit" ? DEPENDENCY_LIMIT_WHY : `this lease's dependency on the work in this turn's staging could not be recorded (${reason})` };
        }
      }
      const dependsOn = sources.length ? { depends_on: sources.map((s) => s.lease_id) } : {};
      // An undo still owed is the lease's, whichever staging it was owed
      // under: done before this lease is brought up to any staging. So is
      // one for a local call that ran and was never followed up (the
      // gateway stopped before afterCall).
      const was = store.tracked(leaseId);
      const orphaned = Boolean(was?.in_call && was.in_call !== callToken && info.project === "local");
      if (was?.unsynced || orphaned) {
        const s = await synced(leaseId);
        if (!s.ok) return refuse(s.reason || "sync_failed");
        const under = store.get(was.staging_id) ? was.staging_id : state.id;
        const u = await undoLocal(leaseId, info, store, under, was.files, dir);
        if (u.why) return refuse(u.why);
      }
      let have = store.tracked(leaseId)?.files ?? null;
      if (!have) {
        const s = await synced(leaseId);
        if (!s.ok) return refuse(s.reason || "sync_failed");
        have = await scanSelected(dir, cacheOf(leaseId), store.ignore());
      }
      const opened = () => {
        if ((info.envelope ?? "ReadOnly") === "ReadOnly") return null;
        running.set(leaseId, (running.get(leaseId) ?? 0) + 1);
        store.markCall(leaseId, callToken);
        return null;
      };
      const plan = store.bringUpPlan(state, have);
      if (!plan.writes.length && !plan.deletes.length) {
        if (store.tracked(leaseId)?.staging_id !== state.id) store.track(leaseId, state.id, have);
        return opened();
      }
      const w = await writePlan(leaseId, info, store, dir, plan);
      if (w.why) return refuse(w.why);
      const via = w.via;
      const next = { ...have };
      for (const w of plan.writes) next[w.path] = { sha256: w.sha256, size: w.size, exec: w.exec };
      for (const rel of plan.deletes) delete next[rel];
      store.track(leaseId, state.id, next);
      emit("bring_up", {
        lease_id: leaseId,
        staging_id: state.id,
        base_generation: state.base_generation,
        via,
        writes: plan.writes.length,
        deletes: plan.deletes.length,
        digest: pathsDigest([...plan.writes.map((w) => w.path), ...plan.deletes]),
        ...dependsOn,
      });
      return opened();
    } catch (e) {
      return refuse(e.message || String(e));
    }
  }

  /** Undoes what a local lease's call changed in the files its copy was
   *  brought up to (`have`), keeping its versions as a backup. Files `have`
   *  does not hold stay. When the copy cannot be written, it is tracked as
   *  it is, so its next bring-up writes them back. Returns { paths, backup,
   *  via } or, when they are not undone yet, { paths, backup, why }. */
  async function undoLocal(leaseId, info, store, stagingId, have, dir) {
    const after = await scanSelected(dir, cacheOf(leaseId), store.ignore());
    const plan = store.undoPlan(have, after);
    const paths = plan.writes.map((w) => w.path);
    if (!paths.length) {
      store.track(leaseId, stagingId, have);
      return { paths };
    }
    const t = taint();
    const backup = store.backupLease(stagingId, { lease: leaseId, row: info.label ?? null, dir, paths, taint: t });
    let w;
    try {
      w = await writePlan(leaseId, info, store, dir, plan);
    } catch (e) {
      w = { why: e.message || String(e) };
    }
    const fields = { lease_id: leaseId, staging_id: stagingId, backup: backup.id, files: paths.length, digest: pathsDigest(paths), ...(t ? { tainted: true } : {}) };
    if (w.why) {
      const left = { ...have };
      for (const rel of paths) {
        if (after[rel]) left[rel] = after[rel];
        else delete left[rel];
      }
      store.track(leaseId, stagingId, left);
      emit("undo", { ...fields, refused: w.why });
      return { paths, backup, why: w.why };
    }
    store.track(leaseId, stagingId, have);
    emit("undo", { ...fields, via: w.via });
    return { paths, backup, via: w.via };
  }

  const restoreHint = (id) => {
    const rows = publishRows();
    return rows.length
      ? `restore(backup="${id}", authority="${rows[0]}") puts them into this turn's staging`
      : "restore puts them into a turn's staging under a publish row, which this turn does not hold";
  };

  /** After a local lease's call: its changes to the work's files are undone. */
  async function afterLocalCall(leaseId, info, store, stagingId, tracked) {
    const dir = workspacePath(stateRoot, leaseId);
    const s = stagingId ? await synced(leaseId) : { ok: false, reason: "its staging is gone" };
    if (!s.ok) {
      store.track(leaseId, stagingId ?? tracked.staging_id, tracked.files, { unsynced: true });
      emit("undo", { lease_id: leaseId, staging_id: stagingId ?? tracked.staging_id, refused: "not_synced" });
      return (
        `\n[staging] this call ran under a local row, and its files did not come back from the sandbox (${s.reason || "sync_failed"}): ` +
        "what it changed in the work's files is undone before this lease's next call.\n"
      );
    }
    try {
      const u = await undoLocal(leaseId, info, store, stagingId, tracked.files, dir);
      if (!u.paths.length) return null;
      const label = info.label ? ` (${info.label})` : "";
      if (u.why) {
        return (
          `\n[staging] this call ran under a local row${label}; its changes to ${u.paths.length} of the work's file(s) (${list(u.paths)}) ` +
          `could not be undone now (${u.why}) and are undone before this lease's next call. GAS keeps them as backup ${u.backup.id}; ${restoreHint(u.backup.id)}.\n`
        );
      }
      return (
        `\n[staging] this call ran under a local row${label}: its changes to ${u.paths.length} of the work's file(s) were undone (${list(u.paths)}). ` +
        `GAS keeps them as backup ${u.backup.id}; ${restoreHint(u.backup.id)}. New files it made stay in this lease.\n`
      );
    } catch (e) {
      log(`staging: undo on ${leaseId} failed: ${e.message || e}`);
      store.track(leaseId, stagingId, tracked.files, { unsynced: true });
      emit("undo", { lease_id: leaseId, staging_id: stagingId, refused: "undo_failed" });
      return `\n[staging] this call ran under a local row, and undoing its changes failed (${e.message || e}); they are undone before this lease's next call.\n`;
    }
  }

  /** After a call that ran on `leaseId`: a publish lease's changes commit
   *  into the staging; a local lease's are undone. Returns what the model
   *  is told, or null. */
  /** A call on `leaseId` was followed up: the last of this process's
   *  running calls on it takes the mark off. */
  function callEnded(leaseId) {
    const n = (running.get(leaseId) ?? 0) - 1;
    if (n > 0) {
      running.set(leaseId, n);
      return;
    }
    running.delete(leaseId);
    const work = workRoot();
    if (work) storeOf(work).markCall(leaseId, null);
  }

  async function afterCall(leaseId) {
    let note;
    try {
      note = await committed(leaseId);
    } finally {
      callEnded(leaseId);
    }
    const parked = parkedNote;
    parkedNote = null;
    return note || parked ? `${note ?? ""}${parked ?? ""}` : null;
  }

  async function committed(leaseId) {
    const work = workRoot();
    const info = work ? leaseInfo(leaseId) : null;
    if (!info || (info.envelope ?? "ReadOnly") === "ReadOnly") return null;
    const store = storeOf(work);
    const cur = current.get(work);
    if (info.project === "local") {
      // Undone against the copy it was brought up to, under that staging,
      // even when another one opened while the call ran.
      const own = store.tracked(leaseId);
      if (!own || own.unsynced) return null;
      const under = [own.staging_id, cur?.id].find((id) => id && store.get(id)) ?? null;
      return afterLocalCall(leaseId, info, store, under, own);
    }
    const tracked = cur ? store.tracked(leaseId, cur.id) : null;
    if (!tracked || tracked.unsynced) return null;
    const dir = workspacePath(stateRoot, leaseId);
    const s = await synced(leaseId);
    if (!s.ok) {
      emit("commit_refused", { lease_id: leaseId, staging_id: cur.id, reason: "not_synced" });
      return `\n[staging] this call's changes did not commit: the lease's files did not come back from the sandbox (${s.reason || "sync_failed"}).\n`;
    }
    try {
      const after = await scanSelected(dir, cacheOf(leaseId), store.ignore());
      if (!changedPaths(tracked.files, after).length) return null;
      const t = taint();
      const r = store.commit(cur.id, { lease: leaseId, row: info.label ?? null, dir, have: tracked.files, now: after, taint: t });
      if (r.committed) {
        emit("commit", {
          lease_id: leaseId,
          staging_id: cur.id,
          commit_id: r.commit_id,
          files: r.committed.length,
          digest: pathsDigest(r.committed),
          replaces: byCommit(r.replaced),
          ...(t ? { tainted: true } : {}),
        });
        const under = info.label ? ` under ${info.label}` : "";
        return `\n[staging] committed ${r.committed.length} file(s)${under} to this turn's staging. Call release before your final answer to give them to the developer.\n`;
      }
      emit("commit_refused", { lease_id: leaseId, staging_id: cur.id, reason: r.reason, files: r.refused.length, digest: pathsDigest(r.refused), saved: r.saved ?? null });
      return (
        `\n[staging] this call's changes did not commit (${r.reason}): ${list(r.refused)} changed in this turn's staging since this lease's copy was brought up. ` +
        `GAS keeps this lease's versions as backup ${r.saved}; ${restoreHint(r.saved)} where it still holds what it held then. ` +
        "This lease's next call brings the staging's versions in.\n"
      );
    } catch (e) {
      log(`staging: commit of ${leaseId} failed: ${e.message || e}`);
      emit("commit_refused", { lease_id: leaseId, staging_id: cur.id, reason: "commit_failed" });
      return `\n[staging] this call's changes did not commit: ${e.message || e}.\n`;
    }
  }

  /** A staging with changes no release took is parked; one without is dropped. */
  function park(work, reason) {
    const cur = current.get(work);
    if (!cur) return;
    current.delete(work);
    const store = storeOf(work);
    const state = store.get(cur.id);
    if (!state || state.parked) return;
    const changed = store.changes(state);
    if (!changed.length) {
      store.discard(state.id);
      return;
    }
    store.park(state.id);
    emit("park", { staging_id: state.id, turn: state.turn, reason, files: changed.length, digest: pathsDigest(changed) });
    log(`staging: ${state.id} parked (${reason}): ${changed.length} unreleased file(s)`);
  }

  /** A new turn carries on the session's open staging. */
  function turnStarted(turn) {
    for (const [work, cur] of [...current]) {
      if (cur.turn === turn) continue;
      if (storeOf(work).carry(cur.id, { turn })) cur.turn = turn;
      else current.delete(work);
    }
  }

  function sessionEnding() {
    for (const work of [...current.keys()]) park(work, "session_end");
  }

  function recordRelease(id, by, r, approval = null) {
    const fields = {
      staging_id: id,
      by,
      ...(r.revoked ? { revoked: r.revoked } : {}),
      ...(r.generation !== undefined ? { generation: r.generation } : {}),
      files: r.files?.length ?? 0,
      ...(r.files ? { digest: pathsDigest(r.files) } : {}),
      ...(r.attribution ? { attribution: byCommit(r.attribution) } : {}),
      ...(r.not_live ? { not_live: r.not_live } : {}),
      ...(r.withdrawal ? { withdrawal: r.withdrawal } : {}),
      ...(r.changed ? { changed: r.changed } : {}),
      ...(approval
        ? { approval_id: approval.approval_id, approved_by: approval.decided_by ?? null, approved_role: approval.decided_role ?? null, changes_digest: approval.digest }
        : {}),
      ...(approval?.auto_check ? { auto_check: approval.auto_check } : {}),
      ...(r.cleared_mark ? { cleared_mark: true } : {}),
      ...(r.cleared_taint ? { cleared_taint: true } : {}),
      ...(r.reconciliation_pending ? { reconciliation_pending: true } : {}),
      ...(r.lock_cleanup_failed ? { lock_cleanup_failed: true } : {}),
      ...(r.held ? { held: true } : {}),
    };
    if (r.outcome === "released" || r.outcome === "nothing_to_release" || r.outcome === "stale_base") emit("release", { ...fields, outcome: r.outcome });
    else emit("release_refused", { ...fields, reason: r.outcome });
  }

  const sameSet = (a, b) => {
    const ka = Object.keys(a);
    if (ka.length !== Object.keys(b).length) return false;
    const same = (x, y) => (!x || !y ? !x && !y : x.sha256 === y.sha256 && Boolean(x.exec) === Boolean(y.exec));
    return ka.every((rel) => b[rel] && a[rel].commit === b[rel].commit
      && same(a[rel].before, b[rel].before) && same(a[rel].after, b[rel].after));
  };

  const digestOf = (value) => `sha256:${createHash("sha256").update(canonicalJson(value)).digest("hex")}`;
  const sameKey = (a, b) => a.taint === b.taint && a.rule === b.rule && a.provenance === b.provenance;

  /** The only path onto the head, including late approvals. The store
   *  supplies its locked snapshot, not an earlier read by the gateway.
   *  Review keeps that snapshot; publication additionally needs the
   *  writer's receipt for exactly this candidate head. */
  function guardedRelease(store, id, asking, entry = null, approvedUnder = null) {
    let review;
    const authorize = ({ state, changed, next, onHold }) => {
      const { sources, unattributed } = store.stagedBy(state);
      if (unattributed.length || state.work !== store.work || state.id !== id) return { outcome: "lease_revoked", not_live: "source" };
      const rows = state.rows ?? [];
      const versions = changed.map((path) => {
        const commit = state.wrote[path];
        return { path, commit, writer: state.committed_by[commit] };
      });
      const writers = [...new Set(versions.map((v) => v.writer.lease_id))];
      const provenance = digestOf({ versions, rows, mark: state.tainted });
      const t = taint();
      const key = t ? `${t.taint_id}:${t.generation}` : null;
      if (entry && entry.bound.provenance !== provenance) return { outcome: "approval_stale" };
      if (entry && entry.bound.taint !== key) return { outcome: "decision_stale", changed: "taint" };
      const fence = next && {
        staging_id: id,
        generation: next.generation,
        digest: digestOf({ next, provenance, asking, taint: key, hold: onHold?.hold_id, approval: entry?.approval_id }),
        ...(entry ? { approved_rule: entry.bound.rule } : {}),
      };
      const result = check({ work: store.work, asking, rows, sources, writers, fence });
      if (result.changed || (entry && result.ok && entry.bound.rule !== result.rule)) return { outcome: "decision_stale", changed: "approver_rule" };
      if (result.withdrawal) return { outcome: "row_withdrawn", not_live: result.not_live ?? "work", withdrawal: result.withdrawal };
      if (result.ok !== true || (fence && result.digest !== fence.digest)) return { outcome: "lease_revoked", not_live: result.not_live ?? "work" };
      if (!next) review = { state, bound: { taint: key, rule: result.rule, provenance } };
      return { ok: true };
    };
    const result = store.release(id, {
      taint: taint(),
      approved: entry?.set,
      approvedUnder,
      checked: entry?.decided_role === AUTO_CHECK,
      seenThrough: entry?.seen_through ?? null,
      authorize,
    });
    return { result, review };
  }

  /** The generation a person last saw of the head `state` started from, when
   *  releases GAS's own checks approved came after it; else null. */
  function unseenSince(store, state) {
    const h = store.head();
    const since = h?.unseen_since;
    return h && h.generation === state.base_generation && Number.isSafeInteger(since) && since < h.generation ? since : null;
  }

  /** A release by `by` (agent | developer) of staging `id` of `work`;
   *  `asking`: the agent's turn lease. */
  async function releaseOutcome(store, id, by, work, asking = undefined) {
    const { result: r, review } = guardedRelease(store, id, asking);
    if (r.outcome !== "needs_approval") {
      recordRelease(id, by, r);
      return r;
    }
    const { state, bound } = review;
    const set = store.releaseChanges(state);
    const holdId = r.held?.hold_id ?? null;
    const held = { ...r, marked: Boolean(state.tainted), held: Boolean(holdId) };
    const had = asks.get(id);
    if (had?.state === "pending" && had.asking === asking && had.hold_id === holdId && sameSet(had.set, set) && sameKey(had.bound, bound)) {
      return { ...held, outcome: "awaiting_approval", approval_id: had.approval_id };
    }
    const refuse = (reason, extra = {}) => {
      recordRelease(id, by, { ...held, outcome: reason });
      return { ...held, ...extra, outcome: reason };
    };
    // An approver's hold is never the developer's to decide at the door.
    const atDoor = developerDecides && !holdId;
    if (!askRelease && !atDoor) return refuse("no_approver");
    let changes;
    try {
      const side = (key) => Object.fromEntries(Object.entries(set).filter(([, e]) => e[key]).map(([rel, e]) => [rel, e[key]]));
      changes = await manifestChanges({ before: side("before"), after: side("after"), pathOf: (_side, _rel, f) => store.objectPath(f.sha256) });
    } catch (e) {
      return refuse("changes_unread", { why: String(e.message || e).slice(0, 200) });
    }
    let checked = null;
    if (autoCheck && !holdId && bound.rule !== "approvers") {
      try {
        checked = await autoCheck({ staging_id: id, by, changes });
      } catch (e) {
        log(`staging: the automatic check of ${id} failed: ${e.message || e}`);
        checked = { pass: false, record: { pass: false, why: "the automatic check failed" } };
      }
    }
    // A person is shown the head since the generation a person last saw, so
    // what GAS's own checks let onto it meanwhile is in what they approve.
    const passed = checked?.pass === true;
    let shown = changes;
    const since = passed ? null : unseenSince(store, state);
    if (since !== null) {
      const before = store.generationFiles(since);
      if (!before) return refuse("changes_unread", { why: `generation ${since} of the head is not kept` });
      try {
        const all = await manifestChanges({ before, after: state.files, pathOf: (_side, _rel, f) => store.objectPath(f.sha256) });
        // One that only undoes what passed leaves nothing changed since: it
        // is shown by itself, as an approval needs a changed file.
        if (all.entries.length) shown = { ...all, base_generation: since };
      } catch (e) {
        return refuse("changes_unread", { why: String(e.message || e).slice(0, 200) });
      }
    }
    const entry = {
      approval_id: randomUUID(), set, digest: shown.digest, changes: shown, by, work, asking, bound, hold_id: holdId,
      seen_through: state.base_generation,
      state: "pending", decided_by: null, decided_at: null, at: Date.now(), auto_check: checked?.record ?? null,
    };
    asks.set(id, entry);
    if (passed) {
      return decided(store, id, entry, { decision: "approved", approver: AUTO_CHECK, approver_role: AUTO_CHECK, decided_at: Date.now() / 1000 });
    }
    let asked = null;
    try {
      asked = askRelease && await askRelease(
        {
          approval_id: entry.approval_id,
          staging_id: id,
          by,
          turn: state.turn,
          session: state.session,
          base_generation: state.base_generation,
          generation: r.generation,
          marked: held.marked,
          mark: state.tainted ?? null,
          rows: state.rows ?? [],
          approver_rule: bound.rule,
          held: held.held,
          changes: shown,
          auto_check: entry.auto_check,
        },
        (d) => decided(store, id, entry, d),
      );
    } catch (e) {
      log(`staging: asking to release ${id} failed: ${e.message || e}`);
    }
    if (!asked && !atDoor) {
      if (asks.get(id) === entry) asks.delete(id);
      return refuse("no_approver");
    }
    emit("release_held", {
      staging_id: id,
      by,
      approval_id: entry.approval_id,
      generation: r.generation,
      files: r.files.length,
      digest: pathsDigest(r.files),
      changes_digest: shown.digest,
      ...(held.marked ? { marked: true } : {}),
      ...(asked ? {} : { approver: "none" }),
      ...(holdId ? { hold_id: holdId } : {}),
      ...(entry.auto_check ? { auto_check: entry.auto_check } : {}),
    });
    return { ...held, outcome: "awaiting_approval", approval_id: entry.approval_id, staging_id: id, at_door: atDoor };
  }

  /** The approver's decision on a held release: approved, it lands if the
   *  staging still holds exactly what was shown. Returns the outcome. A
   *  release already decided, at the door or by the approver, stays so. */
  function decided(store, id, entry, d) {
    if (entry.state !== "pending") return { outcome: entry.state, already: true };
    entry.decided_by = d?.approver ?? null;
    entry.decided_role = d?.approver_role ?? null;
    entry.decided_at = d?.decided_at ?? Date.now() / 1000;
    if (asks.get(id) !== entry) {
      entry.state = "superseded";
      return { outcome: "superseded" };
    }
    let r;
    if (d?.decision !== "approved") {
      const outcome = d?.decision === "expired" || d?.decision === "unavailable" ? d.decision : "denied";
      r = { outcome, files: Object.keys(entry.set) };
    } else {
      // Under a hold only an approver's approval of what was asked under it lands.
      const approvedUnder = entry.hold_id && d.approver_role === "approver" ? entry.hold_id : null;
      try {
        r = guardedRelease(store, id, entry.asking, entry, approvedUnder).result;
      } catch (e) {
        log(`staging: approved release of ${id} failed: ${e.message || e}`);
        r = { outcome: "release_failed", files: [] };
      }
      // A person shown less than the head holds now clears no taint.
      if (r.outcome === "released" && entry.decided_role !== AUTO_CHECK && r.unseen_since === undefined) {
        let c = null;
        try {
          c = onApproved(entry);
        } catch (e) {
          log(`staging: after release ${entry.approval_id}: ${e.message || e}`);
        }
        if (c?.cleared) r = { ...r, cleared_taint: true };
      }
    }
    entry.state = r.outcome;
    recordRelease(id, entry.by, r, entry);
    // An automatic pass answers the release call itself.
    if (entry.by === "agent" && entry.decided_role !== AUTO_CHECK) {
      const text = (DECIDED_TEXT[r.outcome] ?? ((x, e) => `release ${e.approval_id}: ${x.outcome}.`))(r, entry);
      notes.push(`[staging] ${text}`);
    }
    return r;
  }

  /** `text` (a tool result) with what the agent has not been told of its held releases. */
  function tell(text) {
    if (!notes.length || typeof text !== "string") return text;
    const told = notes.splice(0);
    return `${text}${text && !text.endsWith("\n") ? "\n" : ""}${told.join("\n")}\n`;
  }

  /** The release tool: this turn's staging onto the head; `asking`: the turn's lease. */
  async function release(asking = null) {
    const work = workRoot();
    const cur = work ? current.get(work) : null;
    if (!cur) return RELEASE_TEXT.no_staging();
    const store = storeOf(work);
    const r = await releaseOutcome(store, cur.id, "agent", work, asking);
    const text = (RELEASE_TEXT[r.outcome] ?? (() => r.outcome))(r, "agent");
    const parked = r.outcome === "nothing_to_release" ? parkedOf(store) : [];
    return parked.length ? `${text} But ${parkedText(store, parked)}` : text;
  }

  /** The adopt tool: a parked staging (the latest, or `id`) becomes this
   *  turn's; `asking`: the turn's lease. */
  function adopt(id = null, asking = null) {
    const work = workRoot();
    if (!work) return "adopt_refused: the session has no work yet.";
    if (!check({ work, asking }).ok) return "adopt_refused: lease_revoked: this turn's lease is no longer live.";
    const store = storeOf(work);
    const cur = current.get(work);
    const open = cur ? store.get(cur.id) : null;
    if (open && !open.parked && store.changes(open).length) {
      return "adopt_refused: this turn's staging already holds changes. Release them first.";
    }
    const parked = store.list().filter((s) => s.parked);
    const pick = id ? parked.find((s) => s.id === id) : parked.at(-1);
    if (!pick) return id ? `adopt_refused: no parked staging ${id}.` : "adopt_refused: this work has no parked staging.";
    const allow = (state) => {
      const { sources, unattributed } = store.stagedBy(state);
      if (state.work !== work || unattributed.length) return false;
      const writers = [...new Set(store.changes(state).map((rel) => state.committed_by[state.wrote[rel]].lease_id))];
      return check({ work, asking, sources, writers }).ok;
    };
    const r = store.adopt(pick.id, { session, turn: currentTurn(), allow });
    if (r.refused) return `adopt_refused: ${r.refused}.`;
    if (open && !open.parked) store.discard(open.id);
    current.set(work, { id: pick.id, turn: currentTurn() });
    const changed = store.changes(r.state);
    emit("adopt", { staging_id: pick.id, from_session: pick.session, from_turn: pick.turn, files: changed.length, digest: pathsDigest(changed) });
    return `adopted: staging ${pick.id} from turn ${pick.turn} is this turn's, with ${changed.length} unreleased file(s): ${list(changed)}. Your leases get them at their next call.`;
  }

  /** The restore tool: backup `id`'s versions into this turn's staging,
   *  under `pick` ({ lease_id, label }), a publish row's lease of the turn. */
  function restore(id, pick) {
    const work = workRoot();
    if (!work) return "restore_refused: the session has no work yet.";
    const store = storeOf(work);
    const b = store.getBackup(id);
    if (!b) return `restore_refused: no backup ${id} of this work.`;
    if (!store.head()) return "restore_refused: this work has no staging yet.";
    const state = openStaging(store);
    const allow = (backup) => {
      const sources = [{ lease_id: pick.lease_id, row: pick.label }, { lease_id: backup.lease_id, row: backup.row }];
      return backup.work === work && check({ work, asking: pick.lease_id, sources, writers: [pick.lease_id] }).ok;
    };
    const r = store.restore(state.id, id, { lease: pick.lease_id, row: pick.label ?? null, taint: taint(), allow });
    const base = { staging_id: state.id, backup: id, kind: b.kind, lease_id: pick.lease_id };
    if (r.refused) {
      emit("restore_refused", { ...base, reason: r.refused, files: r.files?.length ?? 0, ...(r.files ? { digest: pathsDigest(r.files) } : {}) });
      if (r.refused === "changed_in_staging") {
        return `restore_refused: changed_in_staging: ${list(r.files)} changed in this turn's staging since the backup; nothing was restored.`;
      }
      return `restore_refused: ${r.refused}.`;
    }
    if (!r.restored.length) return `restored: this turn's staging already holds backup ${id}; nothing changed.`;
    emit("restore", {
      ...base,
      commit_id: r.commit_id,
      files: r.restored.length,
      digest: pathsDigest(r.restored),
      replaces: byCommit(r.replaced),
      ...(r.tainted ? { tainted: true } : {}),
    });
    return (
      `restored: backup ${id} is in this turn's staging under ${pick.label ?? "the publish row"}: ${r.restored.length} file(s): ${list(r.restored)}. ` +
      "Your leases get them at their next call; call release to give them to the developer." +
      (r.tainted ? " This staging holds content from while the session had read outside content, so its release needs an approver." : "")
    );
  }

  /** An approver's hold on the work's releases (hold_id, by, reason,
   *  session; approver_uid and approver_source for the ledger). Once it
   *  returns, no release of the work lands but one an approver approves
   *  under it. */
  function holdReleases({ hold_id, by = null, reason = null, session: from = null, approver_uid = null, approver_source = null }) {
    const work = workRoot();
    if (!work) return { outcome: "no_work" };
    const r = storeOf(work).hold({ hold_id, by, reason, session: from });
    if (!r.already) emit("hold", { hold_id: r.hold.hold_id, by: r.hold.by, approver_uid, approver_source, reason: r.hold.reason });
    return { outcome: r.already ? "already_held" : "held", hold: r.hold };
  }

  /** Lifts the hold. What waits for an approver still waits. */
  function unholdReleases({ by = null, reason = null, approver_uid = null, approver_source = null } = {}) {
    const work = workRoot();
    if (!work) return { outcome: "no_work" };
    const had = storeOf(work).unhold();
    if (had) emit("unhold", { hold_id: had.hold_id, by, approver_uid, approver_source, reason, held_by: had.by });
    return { outcome: had ? "unheld" : "not_held", hold: had };
  }

  /** For the session door: one backup's files, for the developer to keep. */
  function exportBackup(id, maxBytes = EXPORT_MAX_BYTES) {
    const work = workRoot();
    if (!work) return { outcome: "no_work" };
    const store = storeOf(work);
    const b = store.getBackup(id);
    if (!b) return { outcome: "no_backup" };
    const files = [];
    let total = 0;
    for (const rel of Object.keys(b.files).sort()) {
      const f = b.files[rel];
      if (!f) {
        files.push({ path: rel, deleted: true });
        continue;
      }
      total += f.size;
      if (total > maxBytes) return { outcome: "too_large", bytes: total };
      if (!store.hasObject(f.sha256)) return { outcome: "missing_content", path: rel };
      files.push({ path: rel, exec: Boolean(f.exec), sha256: f.sha256, content: readFileSync(store.objectPath(f.sha256)).toString("base64") });
    }
    emit("export", { backup: id, kind: b.kind, by: "developer", files: files.length, digest: pathsDigest(files.map((f) => f.path)) });
    return { outcome: "exported", id, kind: b.kind, lease_id: b.lease_id, staging_id: b.staging_id, files };
  }

  /** For the session door: the head and every staging of the work. */
  function status() {
    const work = workRoot();
    if (!work) return null;
    const store = storeOf(work);
    const head = store.head();
    const mine = current.get(work)?.id ?? null;
    const diverged = store.diverged();
    const hold = store.held();
    return {
      root: work,
      generation: head?.generation ?? null,
      hold: hold ? { hold_id: hold.hold_id, by: hold.by, at: hold.at } : null,
      diverged: diverged.map((d) => ({ path: d.path, reason: d.reason, generation: d.generation })),
      diverged_count: diverged.length,
      stagings: store.list().map((s) => {
        const a = asks.get(s.id);
        return {
          id: s.id,
          session: s.session,
          turn: s.turn,
          parked: s.parked,
          open_here: s.id === mine,
          base_generation: s.base_generation,
          files: store.changes(s),
          tainted: Boolean(s.tainted),
          created_at: s.created_at,
          release: a ? { approval_id: a.approval_id, state: a.state, by: a.by, decided_by: a.decided_by, decided_role: a.decided_role ?? null, decided_at: a.decided_at } : null,
        };
      }),
      backups: store.backups().map((b) => ({
        id: b.id,
        kind: b.kind,
        lease_id: b.lease_id,
        staging_id: b.staging_id,
        turn: b.turn,
        files: Object.keys(b.files).sort(),
        tainted: Boolean(b.tainted),
        at: b.at,
      })),
    };
  }

  /** The developer's release of a staging at the session door. */
  async function releaseById(id) {
    const work = workRoot();
    if (!work) return { outcome: "no_work" };
    const store = storeOf(work);
    if (!store.get(id)) return { outcome: "no_staging" };
    const r = await releaseOutcome(store, id, "developer", work);
    return { ...r, text: (RELEASE_TEXT[r.outcome] ?? (() => r.outcome))(r, "developer").trim() };
  }

  /** A held release of staging `id` as the developer at the door decides it:
   *  { outcome: "held", ... } or why there is none to decide. */
  function heldAtDoor(id) {
    if (!developerDecides) return { outcome: "not_dev" };
    const work = workRoot();
    if (!work) return { outcome: "no_work" };
    const store = storeOf(work);
    if (!store.get(id)) return { outcome: "no_staging" };
    const entry = asks.get(id);
    if (!entry || entry.state !== "pending") return { outcome: "not_held", state: entry?.state ?? null };
    if (entry.hold_id) return { outcome: "approver_hold", hold_id: entry.hold_id };
    // The service callback captures `entry`. At the door a decision must
    // identify that same request even when its replacement has identical
    // file facts. Keep the file digest separate for the service and audit.
    const digest = digestOf({ staging_id: id, approval_id: entry.approval_id, changes_digest: entry.digest });
    return { outcome: "held", store, entry, digest };
  }

  /** For the session door: the held release and its request-bound digest. */
  function showRelease(id, { file = null, digest: pin = null } = {}) {
    const h = heldAtDoor(id);
    if (h.outcome !== "held") return h;
    const { approval_id, by, changes } = h.entry;
    const { digest } = h;
    if (file !== null) {
      if (pin !== digest) return { outcome: "wrong_digest" };
      const e = changes.entries.find((x) => x.path === file);
      if (!e) return { outcome: "no_file", path: file };
      return { outcome: "held", staging_id: id, approval_id, digest, file: { path: e.path, change: e.change, before: e.before, after: e.after, shown: e.shown, body: e.body } };
    }
    const clipped = Boolean(changes.clipped);
    const since = Number.isSafeInteger(changes.base_generation) ? changes.base_generation : null;
    return {
      outcome: "held",
      staging_id: id,
      approval_id,
      by,
      digest,
      changes_digest: changes.digest,
      counts: changes.counts,
      files: changes.entries.map((e) => e.path),
      diff: changes.diff,
      clipped,
      ...(since !== null ? { base_generation: since } : {}),
      text:
        (since !== null ? `these are the changes since generation ${since}, the head as a person last approved it, with what GAS's own checks released onto it after. ` : "") +
        (clipped ? `the diff above is clipped: read every file's whole diff with project show ${id} --all (or --file PATH) before approving. ` : "") +
        `release ${approval_id}: approve these changes with: project approve ${id} ${digest}`,
    };
  }

  /** The developer decides exactly the pending request shown at the door. */
  function decideRelease(id, { decision, digest = null, by = null }) {
    const h = heldAtDoor(id);
    if (h.outcome !== "held") return h;
    if (digest !== h.digest) return { outcome: "wrong_digest" };
    const r = decided(h.store, id, h.entry, { decision: decision === "approved" ? "approved" : "denied", approver: by, approver_role: "developer", decided_at: Date.now() / 1000 });
    const text = (DECIDED_TEXT[r.outcome] ?? ((x, e) => `release ${e.approval_id}: ${x.outcome}.`))(r, h.entry);
    return { ...r, approval_id: h.entry.approval_id, text };
  }

  /** A pull's kept files ([{ path, reason }]): diverged from the head. */
  function kept(files) {
    const work = workRoot();
    if (!work || !Array.isArray(files) || !files.length) return;
    try {
      storeOf(work).markDiverged(files);
    } catch (e) {
      log(`staging: recording diverged files failed: ${e.message || e}`);
    }
  }

  /** The developer's discard of a staging at the session door. */
  function discard(id) {
    const work = workRoot();
    if (!work) return { outcome: "no_work" };
    const store = storeOf(work);
    const state = store.get(id);
    if (!state) return { outcome: "no_staging" };
    if (current.get(work)?.id === id) current.delete(work);
    const changed = store.changes(state);
    store.discard(id);
    emit("discard", { staging_id: id, by: "developer", files: changed.length, digest: pathsDigest(changed) });
    return { outcome: "discarded", files: changed };
  }

  /** Whether a lease may start over from the released head, not from the
   *  files of the lease before it: null before the head, or for one that does
   *  not say where its first files came from; else { from }, that lease, or
   *  null when they were the work-root's own. */
  function startOver(work) {
    const h = storeOf(work).head();
    return h && h.from !== undefined ? { from: h.from } : null;
  }

  /** What a pull reads, or null before the head: the head's generation and
   *  manifest, any earlier generation's (`at`, null when it never had it),
   *  and where each file's content is (`objectPath`, by sha256). */
  function head(work) {
    const store = storeOf(work);
    const h = store.head();
    return h ? { generation: h.generation, files: h.files, at: (n) => store.generationFiles(n), objectPath: (sha) => store.objectPath(sha) } : null;
  }

  /** What a pull would bring that differs from the head at `generation`
   *  (work_changes.js manifestChanges), for the approver deciding on a
   *  taint; null before the head, or when that generation is not kept (a
   *  head from before generations were kept, or one pruned). */
  async function headChanges(work, generation) {
    const store = storeOf(work);
    const h = store.head();
    if (!h) return null;
    const before = store.generationFiles(generation);
    if (!before) return null;
    const c = await manifestChanges({ before, after: h.files, pathOf: (_side, _rel, f) => store.objectPath(f.sha256) });
    return { base_generation: generation, head_generation: h.generation, ...c };
  }

  return {
    beforeCall,
    afterCall,
    turnStarted,
    sessionEnding,
    startOver,
    release,
    adopt,
    restore,
    status,
    releaseById,
    showRelease,
    decideRelease,
    discard,
    exportBackup,
    head,
    headChanges,
    kept,
    tell,
    holdReleases,
    unholdReleases,
  };
}

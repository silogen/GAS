// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The gateway's side of a developer's checkout (GAS #103, shared/project_tree.js),
// reached only through the session door by the account that started the session.
//
//   receive(stream)  the checkout's files, into the work-root's directory, once
//                    (then onReceived(work, dir): the registry hop pins the work):
//                    refused (409) without bound work, after a turn's lease was
//                    seeded (work_started), or when the directory holds files
//                    (work_not_empty). Written to a directory beside the state
//                    root first, then moved in, so a broken upload leaves nothing.
//   manifest()       the work head's files that may leave it (mayLeaveWork):
//                    { root, lease_id, files: { rel: { sha256, size, exec } } }.
//                    When the session sandbox holds the head lease, it is synced
//                    back first, at most every GAS_PROJECT_SYNC_MS (3000; 0 never),
//                    so edits arrive without SANDBOX_SYNC=each. Refused (409)
//                    while the host copy is behind the sandbox's: the last
//                    sync-back failed (head_not_synced), or the sandbox that
//                    held it is gone and its in-sandbox mark stands
//                    (sandbox_lost, tool_plane/session_sandbox.js). The client
//                    reports why, instead of passing the host's older files
//                    off as the agent's latest.
//   send(paths, out) those files from the head, as frames.
//                    Both are refused (409, work_tainted) while `outTainted()`
//                    names a reason: a session changed the work's files after
//                    it read outside content, and no approver has cleared that
//                    taint (shared/work_taint.js). With `outChecked` (the
//                    catalog's tainted_exits, exit_check.js), a manifest of a
//                    staged head first has GAS check that generation for its
//                    purpose; once it passes, that purpose's send of that
//                    generation goes out under the same taint, and its
//                    axis.project_out carries the check. A generation never
//                    changes, so the check holds for what is sent; a head
//                    without staging has no generation and is never checked.
//                    `purpose` is "pull", into the developer's checkout, or
//                    "review", into a new or empty directory (tainted_exits
//                    review): a review is offered to no receipt, and a pass
//                    for one is no pass for a pull.
//   changes(base)    what a pull would bring that differs from lease `base`:
//                    the list, a clipped diff and a digest (work_changes.js),
//                    for the approver deciding on that taint, so not refused for it.
//   landed(receipt)  what one pull did in the checkout, as the client reports
//                    it (counts and digests): recorded, axis.project_landed.
//                    The files it kept (`kept_paths` [{ path, reason }]) go
//                    to `onKept`, so the model is told they did not land.
//                    Only paths the work offered or took in initially count.
//
// The head is the lease the work's next turn would be seeded from
// (tool_plane/workspace_seed.js): the head pointer, else the work-root.
// With GAS_TURN_STAGING=on, once the work has a staged head (`stagedHead`,
// gateway/staging_plane.js), it is that head, which only a release moves:
// the manifest names the work-root as its lease_id and adds the head's
// generation, a send of that generation reads its files by content (never a
// tree a later release changes), and a receive is refused (work_started). Each
// receive, send and receipt is recorded (axis.project_in, axis.project_out,
// axis.project_landed) with counts and digests of names, sizes and hashes,
// never content.

import { randomBytes } from "node:crypto";
import { mkdirSync, readdirSync, renameSync, rmSync } from "node:fs";
import { lstat } from "node:fs/promises";
import { join, resolve } from "node:path";

import { safeLeaseId, workspacePath } from "../shared/state_namespace.js";
import {
  LANDED_REASONS,
  LEASE_OWN,
  credentialName,
  fileFactsAsync,
  inPlaceSink,
  mayLeaveWork,
  readFrames,
  relativeParts,
  scanTreeAsync,
  treeDigest,
  writeFrames,
} from "../shared/project_tree.js";
import { SANDBOX_LOST, SANDBOX_LOST_TEXT, markedInSandbox } from "./tool_plane/session_sandbox.js";
import { holdsNoWork, readHead } from "./tool_plane/workspace_seed.js";
import { workChanges } from "./work_changes.js";

const DEFAULT_MAX_BYTES = 4 * 1024 ** 3;
const DEFAULT_MAX_FILES = 500_000;
const DEFAULT_SYNC_MS = 3000;

const intFromEnv = (raw, fallback) => {
  const n = Number(String(raw ?? "").trim() || NaN);
  return Number.isSafeInteger(n) && n >= 0 ? n : fallback;
};

export class ProjectRefused extends Error {
  constructor(code, detail = "") {
    super(detail ? `${code}: ${detail}` : code);
    this.code = code;
  }
}

/**
 * @param {{ stateRoot: string, identity: object,
 *   executor?: { holds?: (leaseId: string) => boolean, syncLease?: (leaseId: string) => Promise<object> } | null,
 *   record?: (event: "in"|"out"|"landed", fields: object) => void,
 *   log?: (...a: unknown[]) => void, env?: Record<string, string|undefined>, now?: () => number,
 *   outTainted?: () => string | null,
 *   outChecked?: ((work: string, generation: number, purpose: "pull"|"review") => Promise<{ pass: boolean, why?: string, record: object } | null>) | null,
 *   onOffered?: (files: Record<string, { sha256: string, size: number, exec: boolean }>) => void,
 *   onKept?: (kept: { path: string, reason: string }[]) => void,
 *   onReceived?: (work: string, dir: string) => void,
 *   stagedHead?: ((work: string) => { generation: number, files: Record<string, { sha256: string, size: number, exec: boolean }>,
 *     at: (generation: number) => Record<string, { sha256: string, size: number, exec: boolean }> | null,
 *     objectPath: (sha256: string) => string } | null) | null }} opts
 */
export function createProjectDoor({
  stateRoot,
  identity,
  executor = null,
  record = () => {},
  onOffered = () => {},
  onKept = () => {},
  log = () => {},
  env = process.env,
  now = Date.now,
  outTainted = () => null,
  outChecked = null,
  onReceived = () => {},
  stagedHead = null,
}) {
  const root = resolve(stateRoot);
  const maxBytes = intFromEnv(env.GAS_PROJECT_MAX_BYTES, DEFAULT_MAX_BYTES);
  const maxFiles = intFromEnv(env.GAS_PROJECT_MAX_FILES, DEFAULT_MAX_FILES);
  const syncMs = intFromEnv(env.GAS_PROJECT_SYNC_MS, DEFAULT_SYNC_MS);
  // `failed`: the sync-back's error, or null, shared by pulls that overlap it.
  // `at`: when it settled; Infinity while it runs, however long it queues.
  let lastSync = { lease: null, at: 0, failed: Promise.resolve(null) };
  // Hashes of head files by name, size, mtime and inode: a poll rehashes only what changed.
  const facts = new Map();
  // Every path a manifest of the work offered, whatever its head lease: a
  // pull keeps only those (and removals of those), so a receipt names no other.
  const offered = new Map();
  // The initial checkout is also the client's baseline. Keep its eligible
  // names separately: a path can be deleted before the first outgoing manifest.
  // After restart, recover the names from the original work tree, not the head.
  const imported = new Map();

  function workRoot() {
    if (!identity.lineageBound) return null;
    return safeLeaseId(identity.lineage?.campaign_id || identity.lineage?.lease_id);
  }

  /** As the seeder picks a turn's source: the head pointer, else the root. */
  function headOf(work) {
    const key = safeLeaseId(identity.presentedLeaseId) || work;
    return readHead(root, key) ?? (key !== work ? readHead(root, work) : null) ?? work;
  }

  function need() {
    const work = workRoot();
    if (!work) throw new ProjectRefused("no_work", "the session has no work yet");
    return work;
  }

  // Per work: the staged head generations GAS's check passed, for a pull or a
  // review, under the taint outTainted named then
  // ({ tainted, passed: Map("purpose:generation" -> record) }). A pass for a
  // review is no pass for a pull. Another taint is checked again.
  const checked = new Map();

  function passedCheck(work, generation, tainted, purpose) {
    const c = checked.get(work);
    return c && c.tainted === tainted && generation !== null ? (c.passed.get(`${purpose}:${generation}`) ?? null) : null;
  }

  /** The work, unless a taint keeps its files in: then staged head
   *  `generation` must have passed GAS's check for `purpose`. Returns { work, check }. */
  function needOut(generation = null, purpose = "pull") {
    const work = need();
    const tainted = outTainted();
    if (!tainted) return { work, check: null };
    const check = passedCheck(work, generation, tainted, purpose);
    if (!check) throw new ProjectRefused("work_tainted", tainted);
    return { work, check };
  }

  /** GAS's check of staged head `generation` for a tainted pull or review,
   *  when the catalog asks for one for that exit; one that does not pass refuses it. */
  async function checkOut(work, generation, purpose) {
    const tainted = outTainted();
    if (!tainted || !outChecked || passedCheck(work, generation, tainted, purpose)) return;
    let c;
    try {
      c = await outChecked(work, generation, purpose);
    } catch (e) {
      log(`project: the automatic ${purpose} check of generation ${generation} failed: ${e?.message || e}`);
      c = { pass: false, why: "the automatic check failed" };
    }
    if (!c) return;
    if (!c.pass) throw new ProjectRefused("work_tainted", `${tainted}. GAS's automatic check of what this ${purpose} would bring did not pass: ${c.why}`);
    const was = checked.get(work);
    const entry = was?.tainted === tainted ? was : { tainted, passed: new Map() };
    entry.passed.set(`${purpose}:${generation}`, c.record);
    checked.set(work, entry);
  }

  /** The staged head's manifest a send reads: of `generation`, the one the
   *  pull's manifest named, else the head's now. Null without a staged head. */
  function stagedFiles(work, generation) {
    const staged = stagedHead?.(work);
    if (!staged) return null;
    if (generation === undefined || generation === null) return staged;
    const files = staged.at(generation);
    if (!files) throw new ProjectRefused("generation_gone", `the work's head has no generation ${generation}`);
    return { ...staged, generation, files };
  }

  /** Before a send answers: refused as the send would be. */
  function outReady({ generation, purpose = "pull" } = {}) {
    const staged = stagedFiles(need(), generation);
    needOut(staged?.generation ?? null, purpose);
  }

  async function receive(readable) {
    const work = need();
    if (headOf(work) !== work || executor?.holds?.(work) || stagedHead?.(work)) throw new ProjectRefused("work_started", "a turn of this work already started from its files");
    const dir = workspacePath(root, work);
    if (!holdsNoWork(dir)) throw new ProjectRefused("work_not_empty", "the work already has files");
    const staging = join(`${root}.project`, `${work}-${randomBytes(4).toString("hex")}`);
    mkdirSync(staging, { recursive: true, mode: 0o700 });
    const skipped = [];
    const paths = new Set();
    try {
      const got = await readFrames(readable, {
        maxBytes,
        maxFiles,
        onFile: ({ path, exec }) => {
          if (LEASE_OWN.includes(relativeParts(path)[0])) {
            skipped.push(`${path} (the gateway's own name)`);
            return null;
          }
          return inPlaceSink(staging, path, {
            exec,
            onDone: () => {
              if (mayLeaveWork(path)) paths.add(path);
            },
          });
        },
      });
      if (!holdsNoWork(dir) || headOf(work) !== work) throw new ProjectRefused("work_started", "the work changed during the upload");
      mkdirSync(dir, { recursive: true });
      for (const name of readdirSync(staging)) renameSync(join(staging, name), join(dir, name));
      imported.set(work, { paths });
      const { files } = await scanTreeAsync(dir, { skipTop: LEASE_OWN });
      const result = { lease_id: work, files: got.files, bytes: got.bytes, digest: treeDigest(files), skipped };
      log(`project in: ${got.files} files (${got.bytes} bytes) into ${work}`);
      record("in", result);
      try {
        onReceived(work, dir);
      } catch (e) {
        log("project in: after receiving:", e?.message || e);
      }
      return result;
    } finally {
      rmSync(staging, { recursive: true, force: true });
    }
  }

  // `force` syncs whatever the poll's throttle: an approver's comparison is
  // of the sandbox's files as they are, never a copy GAS_PROJECT_SYNC_MS kept.
  async function freshHead(work, { force = false } = {}) {
    const lease = headOf(work);
    const held = () => Boolean(executor?.holds?.(lease));
    if (held() && (syncMs > 0 || force) && executor.syncLease) {
      if (force || lastSync.lease !== lease || now() - lastSync.at >= syncMs) {
        const sync = { lease, at: Infinity, failed: null };
        sync.failed = executor
          .syncLease(lease)
          .then(
            (s) => (s?.ok ? null : s?.reason || "sync_failed"),
            (e) => e?.message || "sync_failed",
          )
          .then((why) => {
            sync.at = now();
            if (why) log(`project: sync of ${lease} before a pull failed: ${why}`);
            return why;
          });
        lastSync = sync;
      }
      const why = await lastSync.failed;
      // The hold may end while the sync-back waits (a release or idle close ahead
      // of it in the executor's queue, a lost sandbox, an approver stop): not_imported.
      if (why && held()) throw new ProjectRefused("head_not_synced", `the sandbox's latest files of ${lease} did not reach the host (${why})`);
    }
    if (!held() && markedInSandbox(root, lease)) throw new ProjectRefused(SANDBOX_LOST, SANDBOX_LOST_TEXT);
    return lease;
  }

  function recoverImport(work) {
    const saved = imported.get(work);
    if (saved) return saved.ready;
    const state = { paths: new Set(), ready: null };
    imported.set(work, state);
    state.ready = (async () => {
      try {
        const dir = workspacePath(root, work);
        const stat = await lstat(dir).catch((e) => {
          if (e.code === "ENOENT") return null;
          throw e;
        });
        if (!stat?.isDirectory()) return;
        const { files } = await scanTreeAsync(dir, {
          keep: (rel, isDir) => mayLeaveWork(rel) && !credentialName(rel, { isDir }),
          skipTop: LEASE_OWN,
          facts: false,
        });
        for (const path of files.keys()) {
          if (state.paths.size >= maxFiles) break;
          state.paths.add(path);
        }
      } catch (e) {
        // A path may have changed during the scan. Retry on the next manifest.
        if (imported.get(work) === state) imported.delete(work);
        if (e.code !== "ENOENT") log(`project: could not recover the initial paths for ${work} (${e.code ?? "unknown error"})`);
      } finally {
        state.ready = null;
      }
    })();
    return state.ready;
  }

  /** A pull's manifest offered `files`: its receipt may name them (landed). */
  function offer(work, files) {
    const paths = offered.get(work) ?? new Set();
    for (const rel of Object.keys(files)) if (paths.size < maxFiles) paths.add(rel);
    offered.set(work, paths);
    onOffered(files);
  }

  // Neither walks nor hashes on the event loop: a poll of a large head does not stall the gateway.
  async function manifest({ purpose = "pull" } = {}) {
    const first = need();
    const staged = stagedHead?.(first);
    if (staged) await checkOut(first, staged.generation, purpose);
    // Read again: the check may have waited on DefenseClaw.
    const { work } = needOut(staged?.generation ?? null, purpose);
    if (work !== first) throw new ProjectRefused("no_work", "the session's work changed during the pull");
    if (staged) {
      const files = Object.fromEntries(Object.entries(staged.files).filter(([rel]) => mayLeaveWork(rel)));
      if (purpose === "pull") {
        await recoverImport(work);
        offer(work, files);
      }
      return { root: work, lease_id: work, generation: staged.generation, files };
    }
    const lease = await freshHead(work);
    const dir = workspacePath(root, lease);
    if (lease !== work && purpose === "pull") await recoverImport(work);
    const listed = await scanTreeAsync(dir, { keep: (rel) => mayLeaveWork(rel), skipTop: LEASE_OWN, facts: false });
    const files = {};
    const seen = new Set();
    for (const [rel, { size, mtimeMs, ino, exec }] of listed.files) {
      const key = `${lease}\0${rel}`;
      const stamp = `${size}:${mtimeMs}:${ino}`;
      let f = facts.get(key);
      if (f?.stamp !== stamp) {
        const fresh = await fileFactsAsync(join(dir, rel));
        if (!fresh) continue;
        f = { ...fresh, stamp };
        facts.set(key, f);
      }
      seen.add(key);
      files[rel] = { sha256: f.sha256, size: f.size, exec };
    }
    for (const key of facts.keys()) if (!seen.has(key)) facts.delete(key);
    if (purpose === "pull") offer(work, files);
    return { root: work, lease_id: lease, files };
  }

  /** What a pull would bring that differs from lease `base`'s files, for the
   *  approver deciding on a taint (work_changes.js): the head synced back as
   *  for manifest, or the staged head's tree once there is one (what send
   *  reads), but never refused for the taint it is shown to decide. Null
   *  when the head is `base` itself, which leaves nothing to compare. */
  async function changes(base) {
    const work = need();
    const from = safeLeaseId(base) || work;
    const staged = stagedHead?.(work);
    if (staged) {
      const c = await workChanges({ baseDir: workspacePath(root, from), headFiles: staged.files, headPath: staged.objectPath, baseLease: from, headLease: work });
      return { ...c, head_generation: staged.generation };
    }
    const lease = await freshHead(work, { force: true });
    if (lease === from) return null;
    return workChanges({ baseDir: workspacePath(root, from), headDir: workspacePath(root, lease), baseLease: from, headLease: lease });
  }

  async function send(paths, out, { generation, purpose = "pull" } = {}) {
    const staged = stagedFiles(need(), generation);
    const { work, check } = needOut(staged?.generation ?? null, purpose);
    const lease = staged ? work : headOf(work);
    const rels = [...new Set(paths)].filter((p) => mayLeaveWork(p) && (!staged || Object.hasOwn(staged.files, p)));
    const from = staged ? (rel) => ({ path: staged.objectPath(staged.files[rel].sha256), exec: Boolean(staged.files[rel].exec) }) : null;
    const sent = await writeFrames(out, staged ? null : workspacePath(root, lease), rels, { from });
    if (sent.files) {
      record("out", {
        lease_id: lease,
        files: sent.files,
        bytes: sent.bytes,
        digest: treeDigest(sent.sent),
        ...(purpose === "review" ? { purpose } : {}),
        ...(check ? { auto_check: { ...check, generation: staged.generation } } : {}),
      });
    }
    return sent;
  }

  /** The client's word for what one pull did in the checkout: counts, a
   *  digest of each list, and how many conflicts of each reason. Recorded as
   *  reported by the client; the gateway cannot see the checkout. */
  function landed(receipt) {
    const work = need();
    const bad = (why) => {
      throw new ProjectRefused("bad_receipt", why);
    };
    if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) bad("not an object");
    if (receipt.root !== work) bad("names other work");
    const lease = safeLeaseId(receipt.lease_id);
    if (!lease) bad("no lease_id");
    const count = (n) => (Number.isSafeInteger(n) && n >= 0 && n <= maxFiles ? n : bad("a count is out of range"));
    const digest = (d) => (d === null || (typeof d === "string" && /^sha256:[0-9a-f]{64}$/.test(d)) ? d : bad("a digest is malformed"));
    const reasons = receipt.reasons ?? {};
    if (typeof reasons !== "object" || Array.isArray(reasons)) bad("reasons is not an object");
    for (const [reason, n] of Object.entries(reasons)) {
      if (!LANDED_REASONS.includes(reason)) bad(`unknown reason ${reason}`);
      count(n);
    }
    const keptPaths = receipt.kept_paths ?? [];
    if (!Array.isArray(keptPaths) || keptPaths.length > count(receipt.kept)) bad("kept_paths is not a list of at most kept");
    const paths = offered.get(work);
    const initial = imported.get(work)?.paths;
    const kept = keptPaths.filter(
      (k) => k && typeof k.path === "string" && LANDED_REASONS.includes(k.reason) &&
        mayLeaveWork(k.path) && (paths?.has(k.path) || initial?.has(k.path)),
    );
    const fields = {
      lease_id: lease,
      written: count(receipt.written),
      removed: count(receipt.removed),
      kept: count(receipt.kept),
      reasons,
      written_digest: digest(receipt.written_digest ?? null),
      removed_digest: digest(receipt.removed_digest ?? null),
      kept_digest: digest(receipt.kept_digest ?? null),
    };
    record("landed", fields);
    if (kept.length) onKept(kept.map(({ path, reason }) => ({ path, reason })));
    return { ok: true };
  }

  return { receive, manifest, changes, send, landed, workRoot, headOf, outReady };
}

// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A work's head and each turn's staging (GAS_TURN_STAGING=on,
// gateway/staging_plane.js).
//
// The head is what the developer pulls: a generation and a manifest
// { rel: { sha256, size, exec } } of content under objects/. It moves only
// when a staging is released onto it, and each release adds one to the
// generation. A generation is never changed once written: its manifest is
// kept under generations/, and the head moves by one rename of state.json,
// the filesystem commit point. The head also identifies the exact staging
// to reconcile if its subsequent save fails. A pull reads the generation
// it was shown, by content, whatever was released meanwhile.
//
// A staging is one turn's copy: the head's manifest it started from (base,
// base_generation) and its own (files). Content lives once, by sha256, under
// objects/. A publish lease commits into it after each call, path by path:
// a path commits only while the staging still holds what that lease's copy
// was brought up to (its tracked version), else the commit is refused whole
// and the lease's versions are kept as a backup.
//
// A local lease's changes to the staging's files are undone after each call
// (undoPlan) and kept as a backup; files the staging does not hold stay in
// the lease. A backup records the staging's versions when it was taken
// (base); restore puts its versions into a staging only where that staging
// still holds them, and carries the backup's taint into it.
//
// Release: nothing changed gives nothing_to_release. Head still at the base
// generation: the staging's changes land, the generation goes up. Head moved
// on: a path both changed differently is a conflict, and nothing lands;
// otherwise the head's changes come into the staging (stale_base), for the
// turn to check and release again.
//
// A staging is marked (tainted) by a commit or restore made while its
// session was tainted, and keeps the mark when parked and adopted. A marked
// staging's release, and any release while the session is tainted, needs
// an approver (needs_approval): approved, it is given the change set the
// approver was shown (releaseChanges), and lands only while the staging
// still holds exactly that (else approval_stale). If the head moved on
// meanwhile, the approved changes land on the head as it is now, unless one
// of its paths changed there too (conflict). An approved landing clears the
// mark. The head keeps the generation a person last saw (unseen_since) while
// releases GAS's own checks approved are on it (release, below).
//
// Hold: an approver may put the work's releases on hold (hold.json). It is
// written under the release lock, so once hold returns, every release takes
// it into account: each needs an approver (needs_approval, with the hold),
// and an approved one lands only when it was approved under that same hold
// (approvedUnder, its hold_id), else it is held. Lifting the hold
// (unhold) lands nothing by itself.
//
// Attribution: every commit and restore has an id, and the staging and the
// head keep, for each path, the id of the commit that last wrote it (wrote;
// null for what the head started with). The staging also keeps the lease
// and row that made each of its commits (committed_by), and for a restore
// the backup it put back too, so stagedBy names every source whose work a
// release would land.
//
// Diverged: the paths a pull kept the developer's own version of, with the
// head's version it kept them over, until the head's version changes.
//
// What a staging may hold (selected): what may leave a work (mayLeaveWork),
// no credential names, nothing named .gas-*, and none of the lease-local
// outputs below (dependencies, caches, build output). Those stay in the lease.
//
// On disk, beside the state root (never in a lease):
//   <root>/<work>/head/state.json               the head
//   <root>/<work>/generations/<n>.json          each generation's manifest
//   <root>/<work>/turns/<id>.json               each staging
//   <root>/<work>/leases/<lease>.json           what each lease's copy was brought up to
//   <root>/<work>/backups/<id>.json             a refused commit's or an undone call's versions
//   <root>/<work>/diverged.json                 the paths pulls kept the developer's version of
//   <root>/<work>/hold.json                     an approver's hold on the work's releases
//   <root>/<work>/objects/<xx>/<sha256>         content
// A work lock serializes staging changes, releases and head reads between
// gateways. Publication is ordered at the writer fence inside this lock.

import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  constants,
  existsSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  readdirSync,
  renameSync,
  rmdirSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
  writeSync,
  chmodSync,
  copyFileSync,
} from "node:fs";
import { dirname, join } from "node:path";

import { ignoreMatcher, parseGitignore } from "./gitignore.js";
import { credentialName, fileFactsAsync, LEASE_OWN, mayLeaveWork, relativeParts, scanTreeAsync } from "./project_tree.js";

const NOFOLLOW = constants.O_NOFOLLOW ?? 0;
const SHA = /^[0-9a-f]{64}$/;
const ID = /^[0-9a-z][0-9a-z-]{0,63}$/;
const LOCK_STALE_MS = 30_000;
const LOCK_WAIT_MS = 10_000;

/** Directory names anywhere in a lease that are its own outputs. */
const LOCAL_DIRS = new Set(["node_modules", ".venv", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox"]);
/** Top-level directory names that are build output. */
const LOCAL_TOP = new Set(["build", "dist"]);
/** Build output a work without a top-level .gitignore keeps out too, at any depth. */
const NO_GITIGNORE = parseGitignore(["target/", ".next/", ".gradle/", "coverage/", "build/", "dist/"].join("\n"));
/** The most of a .gitignore that is read. */
const GITIGNORE_MAX_BYTES = 256 * 1024;

/** GAS_TURN_STAGING: on unless it says off, so a mistyped value keeps the staging. */
export function stagingOn(env = process.env) {
  return String(env.GAS_TURN_STAGING ?? "").trim().toLowerCase() !== "off";
}

/**
 * Whether `rel` (a directory with `isDir`) may be in a staging. `ignore`
 * (gitignoreFor) leaves out what the work's .gitignore does.
 */
export function selected(rel, isDir = false, ignore = null) {
  const parts = relativeParts(rel);
  if (!parts || LEASE_OWN.includes(parts[0])) return false;
  if (parts.some((p) => p.startsWith(".gas-"))) return false;
  const dirs = isDir ? parts : parts.slice(0, -1);
  if (dirs.some((p) => LOCAL_DIRS.has(p) || p.startsWith(".venv-"))) return false;
  if (dirs.length && LOCAL_TOP.has(dirs[0])) return false;
  if (credentialName(rel, { isDir })) return false;
  if (isDir ? parts.some((p) => p === ".git") : !mayLeaveWork(rel)) return false;
  return !ignore?.ignores(parts.join("/"), isDir);
}

/**
 * What a staging leaves out by the work's top-level .gitignore (its text, or
 * null when it has none, which leaves out NO_GITIGNORE's build output),
 * never a path in `held`.
 */
export function gitignoreFor(text, held = []) {
  return ignoreMatcher(text === null ? NO_GITIGNORE : parseGitignore(text), held);
}

/** The text of the regular file at `path`, never through a link; null when
 *  there is none or it is larger than GITIGNORE_MAX_BYTES. */
function readSmallFile(path) {
  let fd;
  try {
    fd = openSync(path, constants.O_RDONLY | NOFOLLOW);
  } catch {
    return null;
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > GITIGNORE_MAX_BYTES) return null;
    return readFileSync(fd, "utf8");
  } finally {
    closeSync(fd);
  }
}

/** Whether two manifest entries (or their absence) are the same file. */
export function sameFile(a, b) {
  if (!a || !b) return !a && !b;
  return a.sha256 === b.sha256 && Boolean(a.exec) === Boolean(b.exec);
}

/** Paths whose entries differ between two manifests, sorted. */
export function changedPaths(from, to) {
  const out = new Set();
  for (const rel of Object.keys(from)) if (!sameFile(from[rel], to[rel])) out.add(rel);
  for (const rel of Object.keys(to)) if (!sameFile(from[rel], to[rel])) out.add(rel);
  return [...out].sort();
}

/** sha256 of a list of paths: what the ledger records instead of names. */
export function pathsDigest(paths) {
  const hash = createHash("sha256");
  for (const p of [...paths].sort()) hash.update(`${p}\n`);
  return `sha256:${hash.digest("hex")}`;
}

/**
 * The selected regular files below `dir`, never through a link, as a
 * manifest. `cache` (a Map) keeps hashes by size, mode, ctime and inode, so
 * a rescan reads only what changed. Not mtime: whoever writes a file can set
 * it back, but not its ctime.
 */
export async function scanSelected(dir, cache = new Map(), ignore = null) {
  const listed = await scanTreeAsync(dir, { keep: (rel, isDir) => selected(rel, isDir, ignore), skipTop: LEASE_OWN, facts: false });
  const files = {};
  const seen = new Set();
  for (const [rel, { size, exec, ctimeMs, ino }] of listed.files) {
    const stamp = `${size}:${exec ? 1 : 0}:${ctimeMs}:${ino}`;
    let f = cache.get(rel);
    if (f?.stamp !== stamp) {
      const fresh = await fileFactsAsync(join(dir, rel));
      if (!fresh) continue;
      f = { ...fresh, stamp };
      cache.set(rel, f);
    }
    seen.add(rel);
    files[rel] = { sha256: f.sha256, size: f.size, exec };
  }
  for (const rel of cache.keys()) if (!seen.has(rel)) cache.delete(rel);
  return files;
}

function readJson(path) {
  try {
    return JSON.parse(readFileSync(path, "utf8"));
  } catch (e) {
    if (e.code === "ENOENT") return null;
    throw e;
  }
}

function prepareJson(path, value) {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const tmp = `${path}.${randomBytes(4).toString("hex")}.tmp`;
  writeFileSync(tmp, `${JSON.stringify(value)}\n`, { mode: 0o600, flag: "wx" });
  return tmp;
}

function writeJson(path, value) {
  const tmp = prepareJson(path, value);
  try {
    renameSync(tmp, path);
  } catch (e) {
    rmSync(tmp, { force: true });
    throw e;
  }
}

function sleepMs(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/** Each parent of `rel` below `root` is a real directory (created when
 *  missing), never a link; throws otherwise. Returns the target path. */
export function safeTarget(root, rel) {
  const parts = relativeParts(rel);
  if (!parts) throw new Error(`not a relative path: ${rel}`);
  let cur = root;
  for (const p of parts.slice(0, -1)) {
    cur = join(cur, p);
    let st = null;
    try {
      st = lstatSync(cur);
    } catch (e) {
      if (e.code !== "ENOENT") throw e;
    }
    if (!st) mkdirSync(cur, { mode: 0o755 });
    else if (!st.isDirectory()) throw new Error(`${rel}: a parent is not a directory`);
  }
  return join(cur, parts.at(-1));
}

/**
 * The staging store of one work.
 * @param {{ root: string, work: string, now?: () => number }} opts
 *   root: the directory beside the state root (`${stateRoot}.staging`).
 */
export function createStagingStore({ root, work, now = Date.now }) {
  const base = join(root, work);
  const headPath = join(base, "head", "state.json");
  const generationPath = (n) => {
    if (!Number.isSafeInteger(n) || n < 0) throw new Error(`not a generation: ${n}`);
    return join(base, "generations", `${n}.json`);
  };
  const holdPath = join(base, "hold.json");
  const turnPath = (id) => {
    if (!ID.test(String(id))) throw new Error(`not a staging id: ${id}`);
    return join(base, "turns", `${id}.json`);
  };
  const leasePath = (lease) => join(base, "leases", `${lease}.json`);
  const backupPath = (id) => {
    if (!ID.test(String(id))) throw new Error(`not a backup id: ${id}`);
    return join(base, "backups", `${id}.json`);
  };
  const objectPath = (sha) => {
    if (!SHA.test(String(sha))) throw new Error(`not a sha256: ${sha}`);
    return join(base, "objects", sha.slice(0, 2), sha);
  };

  /** Copies the regular file at `path` (never through a link) into objects/.
   *  Returns its { sha256, size, exec }, or null when it is not one. */
  function putFile(path) {
    let fd;
    try {
      fd = openSync(path, constants.O_RDONLY | NOFOLLOW);
    } catch {
      return null;
    }
    const tmp = join(base, "objects", `.in-${randomBytes(6).toString("hex")}`);
    mkdirSync(dirname(tmp), { recursive: true, mode: 0o700 });
    let out = null;
    try {
      const st = fstatSync(fd);
      if (!st.isFile()) return null;
      out = openSync(tmp, "wx", 0o600);
      const hash = createHash("sha256");
      const buf = Buffer.alloc(1 << 20);
      let size = 0;
      for (let n; (n = readSync(fd, buf, 0, buf.length, null)) > 0; ) {
        hash.update(buf.subarray(0, n));
        writeSync(out, buf, 0, n);
        size += n;
      }
      closeSync(out);
      out = null;
      const sha256 = hash.digest("hex");
      const dst = objectPath(sha256);
      mkdirSync(dirname(dst), { recursive: true, mode: 0o700 });
      if (existsSync(dst)) unlinkSync(tmp);
      else renameSync(tmp, dst);
      return { sha256, size, exec: (st.mode & 0o100) !== 0 };
    } finally {
      if (out !== null) closeSync(out);
      closeSync(fd);
      rmSync(tmp, { force: true });
    }
  }

  function hasObject(sha) {
    try {
      return statSync(objectPath(sha)).isFile();
    } catch {
      return false;
    }
  }

  /** Writes `entry`'s content at `rel` below `dir`: a temporary file, then a
   *  rename, never through a link or over a directory. */
  function writeAt(dir, rel, entry) {
    const target = safeTarget(dir, rel);
    let st = null;
    try {
      st = lstatSync(target);
    } catch (e) {
      if (e.code !== "ENOENT") throw e;
    }
    if (st?.isDirectory()) {
      try {
        rmdirSync(target);
      } catch {
        throw new Error(`${rel}: a directory is in the way`);
      }
    }
    const tmp = `${target}.gas-${randomBytes(4).toString("hex")}`;
    copyFileSync(objectPath(entry.sha256), tmp, constants.COPYFILE_EXCL);
    chmodSync(tmp, entry.exec ? 0o755 : 0o644);
    renameSync(tmp, target);
  }

  /** Removes the file (or link) at `rel` below `dir`; never a directory, never through a link. */
  function removeAt(dir, rel) {
    let target;
    try {
      target = safeTarget(dir, rel);
    } catch {
      return;
    }
    let st = null;
    try {
      st = lstatSync(target);
    } catch (e) {
      if (e.code !== "ENOENT") throw e;
    }
    if (st && !st.isDirectory()) unlinkSync(target);
  }

  // A large commit or a slow broker is not a crashed owner. Only the
  // contender removing a dead owner's unique marker can reap its directory;
  // never recursively delete a new lock.
  function reapAbandoned(lock) {
    if (Date.now() - statSync(lock).mtimeMs <= LOCK_STALE_MS) return;
    const [marker] = readdirSync(lock);
    const pid = /^(\d+)-[0-9a-f]{16}$/.exec(marker)?.[1];
    if (!pid) return;
    try {
      process.kill(Number(pid), 0);
    } catch (err) {
      if (err.code !== "ESRCH") return;
      rmdirSync(join(lock, marker));
      rmdirSync(lock);
    }
  }

  function withLock(fn) {
    const lock = join(base, "lock");
    const owner = join(lock, `${process.pid}-${randomBytes(8).toString("hex")}`);
    mkdirSync(base, { recursive: true, mode: 0o700 });
    const until = Date.now() + LOCK_WAIT_MS;
    for (;;) {
      try {
        mkdirSync(lock);
        break;
      } catch (e) {
        if (e.code !== "EEXIST") throw e;
        try {
          reapAbandoned(lock);
        } catch {
          /* gone meanwhile */
        }
        if (Date.now() > until) throw new Error("the work's head is locked by another release");
        sleepMs(50);
      }
    }
    let result;
    try {
      mkdirSync(owner);
      result = fn();
    } finally {
      try {
        rmSync(owner, { recursive: true, force: true });
        rmdirSync(lock);
      } catch (e) {
        // Never bypass a stuck lock, or turn an already visible generation
        // into a refusal. Surface the cleanup failure with the release.
        if (result?.outcome !== "released") throw e;
        result.lock_cleanup_failed = true;
      }
    }
    return result;
  }

  function head() {
    return readJson(headPath);
  }

  /** The manifest of `generation` of the head, or null when the head never had it. */
  function generationFiles(generation) {
    if (!Number.isSafeInteger(generation) || generation < 0) return null;
    const h = head();
    if (!h || generation > h.generation) return null;
    if (generation === h.generation) return h.files;
    return readJson(generationPath(generation))?.files ?? null;
  }

  /** Prepare both files first. No reader can see this generation until
   *  the writer allows its publication and the head rename succeeds. */
  function publish(state, guard) {
    const tmp = prepareJson(headPath, state);
    const manifest = generationPath(state.generation);
    let published = false;
    try {
      writeJson(manifest, { work, generation: state.generation, files: state.files, at: state.at });
      const refused = guard?.(state);
      if (refused) {
        rmSync(manifest);
        return refused;
      }
      renameSync(tmp, headPath);
      published = true;
      return null;
    } finally {
      if (!published) rmSync(tmp, { force: true });
    }
  }

  // The head's .gitignore decides, not a lease's: a lease that edits it
  // changes what is left out only once a release puts it on the head.
  let ignoring = null;
  /** What the staging leaves out by the head's .gitignore (gitignoreFor);
   *  null before there is a head. */
  function ignore() {
    const h = head();
    if (!h) return null;
    const g = h.files[".gitignore"] ?? null;
    const key = `${h.generation}:${g?.sha256 ?? "-"}`;
    if (ignoring?.key !== key) ignoring = { key, m: gitignoreFor(g ? (readSmallFile(objectPath(g.sha256)) ?? "") : null, Object.keys(h.files)) };
    return ignoring.m;
  }

  /** The head, first taken from `dir` (a lease's copy of the work): its
   *  selected files, at generation 0, without what its .gitignore leaves
   *  out, except `held`: the paths the developer brought in, which the
   *  checkout's baseline holds, so a head without one would delete it on the
   *  first pull. `from` is the lease whose files that copy started as, null
   *  for the work-root's own, and undefined when that is not known; the head
   *  keeps it, since no commit says who made those files. Returns the head. */
  function initHead(dir, { held = [], from = undefined } = {}) {
    return withLock(() => {
      const had = head();
      if (had) return had;
      const ign = gitignoreFor(readSmallFile(join(dir, ".gitignore")), held);
      const files = {};
      const walk = (rel) => {
        const abs = rel ? join(dir, rel) : dir;
        let entries;
        try {
          entries = readdirSync(abs, { withFileTypes: true });
        } catch (e) {
          if (!rel && e.code === "ENOENT") return;
          throw e;
        }
        for (const entry of entries) {
          const child = rel ? `${rel}/${entry.name}` : entry.name;
          const st = lstatSync(join(dir, child));
          if (st.isDirectory()) {
            if (selected(child, true, ign)) walk(child);
          } else if (st.isFile() && selected(child, false, ign)) {
            const f = putFile(join(dir, child));
            if (f) files[child] = f;
          }
        }
      };
      walk("");
      const state = { work, generation: 0, files, wrote: {}, at: now(), ...(from === undefined ? {} : { from }) };
      publish(state);
      return state;
    });
  }

  const stagingDigest = (state) => createHash("sha256").update(JSON.stringify(state)).digest("hex");

  /** The same post-release staging on the normal path and after restart.
   *  Only paths brought in from a concurrent release change attribution. */
  function releasedState(state, h) {
    const wrote = { ...state.wrote };
    for (const rel of changedPaths(state.files, h.files)) wrote[rel] = h.wrote[rel] ?? null;
    return {
      ...state,
      files: h.files,
      wrote,
      base: h.files,
      base_generation: h.generation,
      released_generation: h.generation,
      ...(h.released.approved ? { tainted: null } : {}),
    };
  }

  /** The committed head is authoritative even if turns/ is still unwritable.
   *  Never replay the approval over a different staging or a later edit. */
  function atHead(state, h) {
    if (!state || h?.released?.staging_id !== state.id || state.base_generation >= h.generation) return state;
    if (stagingDigest(state) !== h.released.staging_digest) throw new Error("cannot reconcile a different staging with the released head");
    return releasedState(state, h);
  }

  function get(id) {
    return atHead(readJson(turnPath(id)), head());
  }

  function save(state) {
    writeJson(turnPath(state.id), state);
    return state;
  }

  function saveAfterCommit(state, result) {
    try {
      save(state);
    } catch {
      result.reconciliation_pending = true;
    }
    return result;
  }

  function list() {
    let names = [];
    try {
      names = readdirSync(join(base, "turns")).filter((n) => n.endsWith(".json"));
    } catch (e) {
      if (e.code !== "ENOENT") throw e;
    }
    const h = head();
    return names.map((n) => atHead(readJson(join(base, "turns", n)), h)).filter(Boolean).sort((a, b) => a.created_at - b.created_at);
  }

  /** A new staging from the head, for `turn` of `session`. */
  function open({ session, turn }) {
    const h = head();
    if (!h) throw new Error("the work has no head yet");
    const id = `s${now().toString(36)}-${randomBytes(3).toString("hex")}`;
    return save({
      id,
      work,
      session,
      turn,
      base_generation: h.generation,
      base: h.files,
      files: h.files,
      wrote: { ...(h.wrote ?? {}) },
      parked: false,
      tainted: null,
      commits: 0,
      committed_by: {},
      created_at: now(),
    });
  }

  function changes(state) {
    return changedPaths(state.base, state.files);
  }

  /** Only the last writer of each *changed* path counts, deletions too.
   *  A restore has two sources: the caller and the original backup. Both
   *  survive parking, adoption and replacement of unrelated paths. */
  function stagedBy(state) {
    const sources = new Map();
    const unattributed = [];
    for (const rel of changes(state)) {
      const writer = state.committed_by?.[state.wrote?.[rel]];
      const contributors = writer?.backup ? [writer, writer.backup] : [writer];
      if (contributors.some((c) => !c?.lease_id)) {
        unattributed.push(rel);
        continue;
      }
      for (const { lease_id, row } of contributors) sources.set(JSON.stringify([lease_id, row]), { lease_id, row });
    }
    return { sources: [...sources.values()].sort((a, b) => a.lease_id.localeCompare(b.lease_id)), unattributed };
  }

  /** What a release of `state` would land: { rel: { before, after } }, the
   *  head's version it started from and the staging's (null: none). */
  function releaseChanges(state) {
    return Object.fromEntries(changes(state).map((rel) => [rel, {
      before: state.base[rel] ?? null,
      after: state.files[rel] ?? null,
      commit: state.wrote?.[rel] ?? null,
    }]));
  }

  /** Whether `state` would still release exactly `approved` (releaseChanges). */
  function sameChanges(state, approved) {
    const changed = changes(state);
    const paths = Object.keys(approved ?? {});
    if (changed.length !== paths.length) return false;
    return changed.every((rel) => approved[rel] && approved[rel].commit === (state.wrote?.[rel] ?? null)
      && sameFile(state.base[rel], approved[rel].before) && sameFile(state.files[rel], approved[rel].after));
  }

  const newCommitId = () => `c${now().toString(36)}-${randomBytes(3).toString("hex")}`;

  /** The commit each of `paths` replaces in `state`: [{ path, commit }]. */
  const replaced = (state, paths) => paths.map((rel) => ({ path: rel, commit: state.wrote?.[rel] ?? null }));

  /** The catalog rows whose leases committed into `state`, with `more`. */
  const withRows = (state, ...more) => [...new Set([...(state.rows ?? []), ...more.filter(Boolean)])].sort();

  /** What the lease's copy was last brought up to, for `stagingId`, or null. */
  function tracked(lease, stagingId = null) {
    const t = readJson(leasePath(lease));
    if (!t || (stagingId && t.staging_id !== stagingId)) return null;
    return t;
  }

  /** `unsynced`: a local lease's call whose files did not come back, so
   *  what it changed is not known yet. */
  function track(lease, stagingId, files, { unsynced = false } = {}) {
    writeJson(leasePath(lease), { lease_id: lease, staging_id: stagingId, files, at: now(), ...(unsynced ? { unsynced: true } : {}) });
  }

  /** A call on `lease` is running in the process `token` names (`in_call`),
   *  or none is (`token` null). A mark from another process is a call that
   *  ran and was never followed up, so what it changed is not known. */
  function markCall(lease, token) {
    const t = readJson(leasePath(lease));
    if (!t || (t.in_call ?? null) === token) return;
    const { in_call: _was, ...rest } = t;
    writeJson(leasePath(lease), token ? { ...rest, in_call: token } : rest);
  }

  /** What bringing a copy at `have` up to the staging writes and removes. */
  function bringUpPlan(state, have) {
    const writes = [];
    const deletes = [];
    for (const rel of changedPaths(have, state.files)) {
      if (state.files[rel]) writes.push({ path: rel, ...state.files[rel] });
      else deletes.push(rel);
    }
    return { writes, deletes };
  }

  /** What undoing a local lease's call writes: each file of `have` (what
   *  its copy was brought up to) that `now` changed or removed. Files `have`
   *  does not hold are the lease's own and stay. */
  function undoPlan(have, now) {
    const writes = [];
    for (const rel of Object.keys(have).sort()) if (!sameFile(have[rel], now[rel])) writes.push({ path: rel, ...have[rel] });
    return { writes, deletes: [] };
  }

  /** A backup of `files` ({ rel: entry | null }, null for a removed file),
   *  with the versions `state` held of them then. */
  function saveBackup(kind, state, { lease, row = null, files, taint = null }) {
    const id = `b${now().toString(36)}-${randomBytes(3).toString("hex")}`;
    const record = {
      id,
      kind,
      work,
      staging_id: state.id,
      session: state.session,
      turn: state.turn,
      lease_id: lease,
      row,
      files,
      base: Object.fromEntries(Object.keys(files).map((rel) => [rel, state.files[rel] ?? null])),
      tainted: state.tainted ?? taint ?? null,
      at: now(),
    };
    writeJson(backupPath(id), record);
    return record;
  }

  /** A backup of what a local lease's call left at `paths` below `dir`,
   *  before they are undone. */
  function backupLease(id, { lease, row = null, dir, paths, taint = null }) {
    const state = get(id);
    if (!state) throw new Error(`no staging ${id}`);
    const files = {};
    for (const rel of paths) files[rel] = putFile(join(dir, rel));
    return saveBackup("undo", state, { lease, row, files, taint });
  }

  function getBackup(id) {
    return ID.test(String(id)) ? readJson(backupPath(id)) : null;
  }

  function backups() {
    let names = [];
    try {
      names = readdirSync(join(base, "backups")).filter((n) => n.endsWith(".json"));
    } catch (e) {
      if (e.code !== "ENOENT") throw e;
    }
    return names.map((n) => readJson(join(base, "backups", n))).filter(Boolean).sort((a, b) => a.at - b.at);
  }

  /**
   * A backup's versions into the open staging `id`, under `lease`. Refused
   * whole (changed_in_staging) when the staging changed one of its files
   * since the backup, to something other than the backup's version. The
   * staging takes the backup's taint, or `taint`.
   */
  function restore(id, backupId, { lease, row = null, taint = null, allow }) {
    const state = get(id);
    if (!state || state.parked) return { refused: "no_staging" };
    const b = getBackup(backupId);
    if (!b) return { refused: "no_backup" };
    if (allow && allow(b) !== true) return { refused: "lease_revoked" };
    const paths = Object.keys(b.files).sort();
    const moved = paths.filter((rel) => !sameFile(state.files[rel], b.base[rel]) && !sameFile(state.files[rel], b.files[rel]));
    if (moved.length) return { refused: "changed_in_staging", files: moved };
    for (const rel of paths) if (b.files[rel] && !hasObject(b.files[rel].sha256)) return { refused: "missing_content", files: [rel] };
    const files = { ...state.files };
    for (const rel of paths) {
      if (b.files[rel]) files[rel] = b.files[rel];
      else delete files[rel];
    }
    const restored = paths.filter((rel) => !sameFile(state.files[rel], files[rel]));
    if (!restored.length) return { restored, tainted: Boolean(state.tainted) };
    const tainted = state.tainted ?? b.tainted ?? taint ?? null;
    const commitId = newCommitId();
    const wrote = { ...(state.wrote ?? {}) };
    for (const rel of restored) wrote[rel] = commitId;
    const backup = { id: b.id, lease_id: b.lease_id, row: b.row, staging_id: b.staging_id };
    const committed_by = { ...state.committed_by, [commitId]: { lease_id: lease, row, backup } };
    save({ ...state, files, wrote, committed_by, rows: withRows(state, row, b.row), commits: state.commits + 1, tainted });
    return { restored, tainted: Boolean(tainted), commit_id: commitId, replaced: replaced(state, restored) };
  }

  /** Writes the plan into `dir` (a lease's copy the gateway may write). */
  function applyTo(dir, plan) {
    for (const rel of plan.deletes) removeAt(dir, rel);
    for (const w of plan.writes) writeAt(dir, w.path, w);
  }

  /**
   * One publish lease's call, into the staging: `have` is what its copy was
   * brought up to, `now` what it holds after the call (scanSelected of
   * `dir`). Returns { committed: [paths], commit_id, replaced } (replaced:
   * the commit each path's earlier version came from) or { refused: [paths],
   * saved }. `taint`, when the session is tainted, marks the staging.
   */
  function commit(id, { lease, row = null, dir, have, now: after, taint = null }) {
    const state = get(id);
    if (!state || state.parked) throw new Error(`no open staging ${id}`);
    const paths = changedPaths(have, after);
    if (!paths.length) return { committed: [] };
    const conflicts = paths.filter((rel) => !sameFile(state.files[rel], have[rel]) && !sameFile(state.files[rel], after[rel]));
    const stored = {};
    for (const rel of paths) {
      if (!after[rel]) continue;
      const f = putFile(join(dir, rel));
      if (!f || f.sha256 !== after[rel].sha256) {
        return { refused: [rel], reason: "changed_during_commit" };
      }
      stored[rel] = { ...f, exec: after[rel].exec };
    }
    if (conflicts.length) {
      const files = Object.fromEntries(paths.map((rel) => [rel, stored[rel] ?? null]));
      const saved = saveBackup("refused_commit", state, { lease, row, files, taint });
      return { refused: conflicts, saved: saved.id, reason: "changed_in_staging" };
    }
    const files = { ...state.files };
    for (const rel of paths) {
      if (stored[rel]) files[rel] = stored[rel];
      else delete files[rel];
    }
    const commitId = newCommitId();
    const wrote = { ...(state.wrote ?? {}) };
    for (const rel of paths) if (!sameFile(state.files[rel], files[rel])) wrote[rel] = commitId;
    const committed_by = { ...state.committed_by, [commitId]: { lease_id: lease, row } };
    save({ ...state, files, wrote, committed_by, rows: withRows(state, row), commits: state.commits + 1, tainted: state.tainted ?? taint ?? null });
    track(lease, id, { ...after });
    return { committed: paths, commit_id: commitId, replaced: replaced(state, paths) };
  }

  /**
   * Release onto the head (see the top of this file). `taint`: the session's,
   * when it is tainted. `approved`: the change set an approver approved;
   * `approvedUnder`: the hold_id it was approved under by an approver, which
   * it needs while the work is on hold. Released, it also gives
   * `attribution`, each file's commit. `authorize` must synchronously
   * accept the locked snapshot, for review (next null) or publication.
   *
   * Unseen: a release GAS's own checks approved (`checked`) leaves on the
   * head the generation a person last saw (`unseen_since`). A person's
   * approval of what the head held at generation `seenThrough` lifts it; a
   * person's approval shown less than the head holds now keeps it, and says
   * so (`unseen_since`). A release that needed no approval keeps it: no
   * person saw the head for it.
   */
  function release(id, { taint = null, approved = null, approvedUnder = null, checked = false, seenThrough = null, authorize } = {}) {
    return withLock(() => {
      const h = head();
      const state = readJson(turnPath(id));
      if (!state) return { outcome: "no_staging" };
      const recovered = atHead(state, h);
      if (recovered !== state) return saveAfterCommit(recovered, { outcome: "nothing_to_release", generation: h.generation });
      const changed = changes(state);
      if (!changed.length) return { outcome: "nothing_to_release", generation: h?.generation ?? null };
      const onHold = held();
      if (approved && onHold && approvedUnder !== onHold.hold_id) return { outcome: "held", files: changed, generation: h.generation, held: onHold };
      const moved = h.generation !== state.base_generation ? changedPaths(state.base, h.files) : [];
      const conflicts = moved.filter((rel) => changed.includes(rel) && !sameFile(h.files[rel], state.files[rel]));
      if (approved && !sameChanges(state, approved)) return { outcome: "approval_stale", files: changed, generation: h.generation };
      if (conflicts.length) return { outcome: "conflict", files: conflicts, generation: h.generation };
      if (!approved && h.generation !== state.base_generation) {
        const files = { ...state.files };
        const wrote = { ...(state.wrote ?? {}) };
        for (const rel of moved) {
          if (changed.includes(rel)) continue;
          if (h.files[rel]) files[rel] = h.files[rel];
          else delete files[rel];
          wrote[rel] = h.wrote?.[rel] ?? null;
        }
        save({ ...state, files, wrote, base: h.files, base_generation: h.generation });
        return { outcome: "stale_base", generation: h.generation, files: moved };
      }
      const guard = (next) => {
        const result = authorize?.({ state, changed, next, onHold });
        if (result?.ok === true) return null;
        if (result?.outcome) return { ...result, files: changed };
        return { outcome: "lease_revoked", not_live: "work", files: changed };
      };
      if (!approved && (state.tainted || taint || onHold)) {
        const refused = guard(null);
        if (refused) return refused;
        return { outcome: "needs_approval", files: changed, generation: h.generation, marked: Boolean(state.tainted), held: onHold };
      }
      // Approved after the head moved on: its changes land on the head as it is now.
      const files = { ...h.files };
      const headWrote = { ...(h.wrote ?? {}) };
      for (const rel of changed) {
        if (state.files[rel]) files[rel] = state.files[rel];
        else delete files[rel];
        headWrote[rel] = state.wrote?.[rel] ?? null;
      }
      for (const [rel, f] of Object.entries(files)) {
        if (!hasObject(f.sha256)) return { outcome: "missing_content", files: [rel] };
      }
      // A different staging must not overwrite the only recovery record
      // until the preceding release is durable in turns/ (or discarded).
      const previous = h.released?.staging_id;
      if (previous && previous !== id) {
        const old = readJson(turnPath(previous));
        const repaired = atHead(old, h);
        if (repaired !== old) save(repaired);
      }
      const generation = h.generation + 1;
      const wasUnseen = Number.isSafeInteger(h.unseen_since) ? h.unseen_since : null;
      const seen = approved && !checked && seenThrough === h.generation;
      const unseen = seen ? null : checked ? (wasUnseen ?? h.generation) : wasUnseen;
      const { unseen_since: _was, ...rest } = h;
      const next = {
        ...rest,
        generation,
        files,
        wrote: headWrote,
        at: now(),
        released: { staging_id: id, staging_digest: stagingDigest(state), session: state.session, turn: state.turn, ...(approved ? { approved: true } : {}) },
        ...(unseen !== null ? { unseen_since: unseen } : {}),
      };
      const landed = releasedState(state, next);
      const result = {
        outcome: "released",
        generation,
        files: changed,
        attribution: changed.map((rel) => ({ path: rel, commit: headWrote[rel] })),
        ...(approved ? { cleared_mark: Boolean(state.tainted) } : {}),
        ...(unseen !== null && approved && !checked ? { unseen_since: unseen } : {}),
      };
      const refused = publish(next, guard);
      return refused ?? saveAfterCommit(landed, result);
    });
  }

  /** The approver's hold on this work's releases ({ hold_id, by, reason, session, at }), or null. */
  function held() {
    return readJson(holdPath);
  }

  /** Puts this work's releases on hold, under the release lock: once it
   *  returns, no release lands unless approved under this hold. A work
   *  already on hold keeps its hold. Returns { hold, already }. */
  function hold({ hold_id, by = null, reason = null, session = null }) {
    if (!ID.test(String(hold_id))) throw new Error(`not a hold id: ${hold_id}`);
    return withLock(() => {
      const had = held();
      if (had) return { hold: had, already: true };
      const record = { hold_id, by, reason, session, at: now() };
      writeJson(holdPath, record);
      return { hold: record, already: false };
    });
  }

  /** Lifts the hold, under the release lock. Returns the hold it lifted, or null. */
  function unhold() {
    return withLock(() => {
      const had = held();
      if (had) rmSync(holdPath, { force: true });
      return had;
    });
  }

  /** Records `kept` ([{ path, reason }], a pull's) as diverged from the head's version now. */
  function markDiverged(kept) {
    const h = head();
    if (!h) return;
    const path = join(base, "diverged.json");
    const had = readJson(path) ?? {};
    const ign = ignore();
    for (const k of kept) {
      if (!selected(k.path, false, ign)) continue;
      had[k.path] = { reason: k.reason, head: h.files[k.path] ?? null, generation: h.generation, at: now() };
    }
    writeJson(path, had);
  }

  /** The paths still diverged: [{ path, reason, generation, at }], sorted.
   *  One whose head version changed since is no longer listed. */
  function diverged() {
    const h = head();
    const had = readJson(join(base, "diverged.json")) ?? {};
    return Object.keys(had)
      .sort()
      .filter((rel) => h && sameFile(h.files[rel], had[rel].head))
      .map((rel) => ({ path: rel, reason: had[rel].reason, generation: had[rel].generation, at: had[rel].at }));
  }

  function park(id) {
    const state = get(id);
    if (!state || state.parked) return state;
    return save({ ...state, parked: true, parked_at: now() });
  }

  /** An open staging, carried on by a later `turn` of its session. */
  function carry(id, { turn }) {
    const state = get(id);
    if (!state || state.parked) return null;
    return save({ ...state, turn });
  }

  /** A parked staging, taken on by `turn` of `session`. */
  function adopt(id, { session, turn, allow }) {
    const state = get(id);
    if (!state) return { refused: "no_staging" };
    if (!state.parked) return { refused: "not_parked" };
    if (allow && allow(state) !== true) return { refused: "lease_revoked" };
    return { state: save({ ...state, parked: false, session, turn, adopted_at: now() }) };
  }

  /** Moves a staging out of the turns (kept under discarded/). */
  function discard(id) {
    const state = get(id);
    if (!state) return null;
    writeJson(join(base, "discarded", `${id}.json`), { ...state, discarded_at: now() });
    rmSync(turnPath(id), { force: true });
    return state;
  }

  // Use the raw functions internally, so calls within a critical section
  // cannot try to reacquire the work lock.
  const locked = (fn) => (...args) => withLock(() => fn(...args));
  return {
    work,
    head: locked(head),
    generationFiles: locked(generationFiles),
    ignore: locked(ignore),
    initHead,
    open: locked(open),
    get: locked(get),
    list: locked(list),
    changes,
    stagedBy,
    releaseChanges,
    tracked,
    track,
    markCall,
    bringUpPlan,
    undoPlan,
    applyTo,
    commit: locked(commit),
    backupLease: locked(backupLease),
    getBackup,
    backups,
    restore: locked(restore),
    release,
    held,
    hold,
    unhold,
    markDiverged: locked(markDiverged),
    diverged: locked(diverged),
    park: locked(park),
    carry: locked(carry),
    adopt: locked(adopt),
    discard: locked(discard),
    objectPath,
    hasObject,
  };
}

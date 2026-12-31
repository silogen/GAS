// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The developer's side of a checkout in and out of a session (GAS #103): runs
// as the developer, so only the developer's account writes the checkout, and
// reaches the gateway only through the session door.
//
// bringIn sends the checkout and records the baseline: what the checkout and
// the work agree on. Left out, and listed: links and special files, top-level
// inbox/ and tmp/ (the gateway's names), what git ignores (asked of git, as
// the developer, in the checkout and in each repository nested in it), names
// that commonly hold credentials whatever git says (shared/project_tree.js
// credentialName), and .git/FETCH_HEAD; of a .git config only its [core] and
// [extensions] sections go. pull writes what the work head changed since into
// the checkout in place (shared/project_tree.js pullInto) and moves the
// baseline on. It never writes into .git, the directory core.hooksPath names
// or a hook manager's files (husky, lefthook, pre-commit), nor a git config
// file the checkout's config includes: those are conflicts. A new path git
// ignores or credentialName names stays in the work. Each pull that changed
// something or found a conflict not reported before posts a receipt (counts
// and digests) to the door's ledger. The baseline is the developer's, at
// $XDG_STATE_HOME/gas/projects/<sha256 of the checkout's path>.json
// (~/.local/state without XDG_STATE_HOME), and names the work it belongs to.
//
// review writes the work head into a new or empty directory instead: no
// baseline, no receipt, never a checkout. Under a taint the door checks it
// for the catalog's tainted_exits review, which by default GAS's own checks
// decide, where a pull needs an approver (gateway/project_door.js). What it
// writes is plain files on the developer's host, outside any sandbox: read
// it before running anything in it.

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, realpathSync, renameSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";

import { fetchProjectFiles, projectManifest, reportProjectLanded, sendProject } from "./session_door.js";
import {
  LEASE_OWN,
  credentialName,
  guardedDirs,
  inPlaceSink,
  isGitConfig,
  isGitFetchHead,
  mayLeaveWork,
  pullInto,
  relativeParts,
  resolvedName,
  sanitizedGitConfig,
  scanTree,
} from "../shared/project_tree.js";

export function baselinePath(checkout, env = process.env) {
  const base = String(env.XDG_STATE_HOME || "").trim() || join(env.HOME || homedir(), ".local", "state");
  const key = createHash("sha256").update(realpathSync(checkout)).digest("hex").slice(0, 32);
  return join(base, "gas", "projects", `${key}.json`);
}

export function loadBaseline(checkout, env = process.env) {
  try {
    const saved = JSON.parse(readFileSync(baselinePath(checkout, env), "utf8"));
    return saved && typeof saved.files === "object" ? saved : null;
  } catch {
    return null;
  }
}

export function saveBaseline(checkout, saved, env = process.env) {
  const file = baselinePath(checkout, env);
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.tmp`;
  writeFileSync(tmp, `${JSON.stringify({ ...saved, checkout: realpathSync(checkout), at: Date.now() / 1000 })}\n`, { mode: 0o600 });
  renameSync(tmp, file);
}

const factsOf = (files) => Object.fromEntries([...files].map(([rel, f]) => [rel, { sha256: f.sha256, exec: f.exec }]));

const GIT_ENV_DROPPED = ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY"];

/** git's stdout in `dir`, as the developer; null when git is missing or
 *  fails. Exit 1 is an answer (check-ignore: nothing ignored). */
function git(dir, args, input) {
  const env = { ...process.env };
  for (const k of GIT_ENV_DROPPED) delete env[k];
  const r = spawnSync("git", ["-C", dir, "-c", "core.fsmonitor=false", ...args], {
    env,
    input,
    maxBuffer: 1 << 28,
    stdio: [input === undefined ? "ignore" : "pipe", "pipe", "ignore"],
  });
  if (r.error || (r.status !== 0 && r.status !== 1)) return null;
  return r.stdout;
}

const nulSplit = (buf) => (buf ? buf.toString("utf8").split("\0").filter(Boolean) : []);

/** `rel` as the checkout's filesystem may resolve each name. */
const resolvedRel = (rel) => (relativeParts(rel) ?? []).map((p) => resolvedName(p) ?? p.toUpperCase().toLowerCase()).join("/");

/** `path` (absolute, or relative to the checkout) as a rel of the checkout,
 *  or null when it is outside it. */
function insideRel(top, path) {
  let abs = resolve(top, path);
  try {
    abs = realpathSync(abs);
  } catch {
    /* not there yet */
  }
  const rel = relative(top, abs).split(sep).join("/");
  return rel && !rel.startsWith("..") && !isAbsolute(rel) ? rel : null;
}

/**
 * What bringIn leaves in the checkout: `keep(rel, isDir)` for scanTree, and
 * `left`, why each was left out.
 */
function whatGoesIn(checkout) {
  const left = [];
  const ignored = new Set();
  const askGit = (at) => {
    const out = git(at ? join(checkout, ...at.split("/")) : checkout, ["ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory"]);
    for (const p of nulSplit(out)) ignored.add((at ? `${at}/${p}` : p).replace(/\/$/, ""));
  };
  askGit("");
  const keep = (rel, isDir) => {
    const why = ignored.has(rel)
      ? "ignored by git"
      : (credentialName(rel, { isDir }) ?? (!isDir && isGitFetchHead(rel) ? "may name a remote" : null));
    if (why) {
      left.push(`${rel}${isDir ? "/" : ""} (${why})`);
      return false;
    }
    if (isDir && existsSync(join(checkout, ...rel.split("/"), ".git"))) askGit(rel);
    return true;
  };
  return { keep, left };
}

/**
 * Sends `checkout` to the session's work-root. Resolves { sent, skipped, root }
 * on success, skipped listing what was left out and why; when the work already
 * has files and this checkout's baseline names that work, { resumed: true,
 * root } and nothing is sent. Rejects with the door's refusal otherwise
 * (work_not_empty, work_started, no_work).
 */
export async function bringIn(door, checkout, { env = process.env } = {}) {
  const goes = whatGoesIn(checkout);
  const { files, skipped } = scanTree(checkout, { skipTop: LEASE_OWN, keep: goes.keep });
  const content = new Map();
  for (const rel of files.keys()) {
    if (!isGitConfig(rel)) continue;
    content.set(rel, Buffer.from(sanitizedGitConfig(readFileSync(join(checkout, ...rel.split("/")), "utf8"))));
    goes.left.push(`${rel} (all but its [core] and [extensions] sections)`);
  }
  let sent;
  try {
    sent = await sendProject(door, checkout, [...files.keys()], { content });
  } catch (e) {
    if (e.code !== "work_not_empty" && e.code !== "work_started") throw e;
    const saved = loadBaseline(checkout, env);
    const { root } = await projectManifest(door);
    if (saved?.root === root) return { resumed: true, root };
    throw Object.assign(new Error(`${e.message}; this checkout was never brought into ${root}`), { code: e.code });
  }
  const baseline = factsOf([...files].filter(([rel]) => mayLeaveWork(rel)));
  saveBaseline(checkout, { root: sent.lease_id, files: baseline }, env);
  return { sent, skipped: [...skipped, ...goes.left, ...(sent.skipped ?? [])], root: sent.lease_id };
}

/** A hook manager's files: what they name runs on the host at the next commit. */
const HOOK_MANAGER_FILE = /^(\.?lefthook(-local)?\.(yml|yaml|json|jsonc|toml)|\.pre-commit-config\.yaml)$/;

/**
 * What in `checkout` a pull never writes: the directory git runs hooks from
 * (core.hooksPath, when it is inside the checkout) and each git config file
 * the checkout's config reads or includes from inside it. Resolves
 * { hooks: rel or null, held(rel) -> reason or null }.
 */
export function landingRules(checkout) {
  const top = realpathSync(checkout);
  const hooksOut = git(checkout, ["rev-parse", "--git-path", "hooks"])?.toString("utf8").trim();
  const hooks = hooksOut ? insideRel(top, hooksOut) : null;
  const configs = new Set();
  const listed = nulSplit(git(checkout, ["config", "--list", "--show-origin", "-z"]));
  for (let i = 0; i + 1 < listed.length; i += 2) {
    if (!listed[i].startsWith("file:")) continue;
    const origin = resolve(top, listed[i].slice("file:".length));
    const at = insideRel(top, origin);
    if (at) configs.add(resolvedRel(at));
    const nl = listed[i + 1].indexOf("\n");
    const key = nl < 0 ? listed[i + 1] : listed[i + 1].slice(0, nl);
    const value = nl < 0 ? "" : listed[i + 1].slice(nl + 1);
    if (/^include(if\..*)?\.path$/i.test(key) && value && !value.startsWith("~")) {
      const inc = insideRel(top, resolve(dirname(origin), value));
      if (inc) configs.add(resolvedRel(inc));
    }
  }
  const hooksAs = hooks ? resolvedRel(hooks) : null;
  const held = (rel) => {
    const as = resolvedRel(rel);
    if (hooksAs && (as === hooksAs || as.startsWith(`${hooksAs}/`))) return "hooks_path";
    if (as.split("/").includes(".husky") || HOOK_MANAGER_FILE.test(as)) return "hook_config";
    if (configs.has(as)) return "git_config";
    return null;
  };
  return { hooks, held };
}

/** The paths of `rels` git ignores in `checkout`. */
function gitIgnores(checkout, rels) {
  if (!rels.length) return [];
  return nulSplit(git(checkout, ["check-ignore", "-z", "--stdin"], `${rels.join("\0")}\0`));
}

const digestOf = (lines) => (lines.length ? `sha256:${createHash("sha256").update(lines.sort().join("\n")).digest("hex")}` : null);
const told = (c) => `${c.path}\0${c.reason}`;

/** The kept files a receipt names, so the model is told: as many as fit KEPT_PATHS_BYTES. */
const KEPT_PATHS_BYTES = 32 * 1024;
function keptPaths(conflicts) {
  const out = [];
  let size = 0;
  for (const { path, reason } of conflicts) {
    size += Buffer.byteLength(JSON.stringify({ path, reason })) + 1;
    if (size > KEPT_PATHS_BYTES) break;
    out.push({ path, reason });
  }
  return out;
}

/**
 * One pull from the work head into `checkout`. Resolves { root, lease_id,
 * written, removed, conflicts, fresh, stayed, receipt }: fresh, the conflicts
 * not in `reported` (a Set the pull adds them to); stayed, new paths left in
 * the work; receipt, "recorded" or why the door did not take it. Rejects with
 * code no_baseline when this checkout was not brought into the session's work.
 */
export async function pull(door, checkout, { env = process.env, reported = new Set() } = {}) {
  const head = await projectManifest(door);
  const saved = loadBaseline(checkout, env);
  if (!saved || saved.root !== head.root) {
    throw Object.assign(new Error(`this checkout was not brought into ${head.root} (start with --project)`), { code: "no_baseline" });
  }
  const rules = landingRules(checkout);
  const added = Object.keys(head.files).filter((rel) => !saved.files[rel] && mayLeaveWork(rel));
  const stay = new Set([...added.filter((rel) => credentialName(rel)), ...gitIgnores(checkout, added)]);
  const done = await pullInto({
    checkout,
    remote: head.files,
    baseline: saved.files,
    guard: guardedDirs(checkout, rules.hooks ? [rules.hooks] : []),
    held: rules.held,
    stay,
    fetch: (rels, onFile, onGone) => fetchProjectFiles(door, rels, onFile, onGone, { generation: head.generation }),
  });
  saveBaseline(checkout, { root: head.root, files: done.baseline }, env);
  const fresh = done.conflicts.filter((c) => !reported.has(told(c)));
  for (const c of fresh) reported.add(told(c));
  let receipt = null;
  if (done.written.length || done.removed.length || fresh.length) {
    const reasons = {};
    for (const c of fresh) reasons[c.reason] = (reasons[c.reason] ?? 0) + 1;
    try {
      await reportProjectLanded(door, {
        root: head.root,
        lease_id: head.lease_id,
        written: done.written.length,
        removed: done.removed.length,
        kept: fresh.length,
        reasons,
        written_digest: digestOf(done.written.map((rel) => `${rel} ${done.baseline[rel]?.sha256 ?? ""}`)),
        removed_digest: digestOf([...done.removed]),
        kept_digest: digestOf(fresh.map((c) => `${c.path} ${c.reason}`)),
        kept_paths: keptPaths(fresh),
      });
      receipt = "recorded";
    } catch (e) {
      receipt = e.message || String(e);
    }
  }
  return {
    root: head.root,
    lease_id: head.lease_id,
    written: done.written,
    removed: done.removed,
    conflicts: done.conflicts,
    fresh,
    stayed: [...stay],
    receipt,
  };
}

/**
 * Pulls every `everyMs` until `signal` aborts. `report(result)` gets each
 * pull that changed something or found a conflict it had not reported yet
 * (result.conflicts holds only those); `fail(error)` each failed pull (the
 * loop goes on).
 */
export async function watch(door, checkout, { everyMs = 1000, signal, report = () => {}, fail = () => {}, env = process.env } = {}) {
  const reported = new Set();
  while (!signal?.aborted) {
    try {
      const r = await pull(door, checkout, { env, reported });
      if (r.written.length || r.removed.length || r.fresh.length) report({ ...r, conflicts: r.fresh });
    } catch (e) {
      fail(e);
    }
    await new Promise((resolve) => {
      const t = setTimeout(resolve, everyMs);
      signal?.addEventListener("abort", () => {
        clearTimeout(t);
        resolve();
      }, { once: true });
    });
  }
}

/**
 * The work head into `into`, a new or empty directory: every file the
 * manifest names, each checked against its sha256, none over another file.
 * Resolves { root, generation, into, written }. Rejects with code not_empty
 * when `into` holds anything, and when a file came back other than named.
 */
export async function review(door, into) {
  const dir = resolve(into);
  let entries = [];
  try {
    entries = readdirSync(dir);
  } catch (e) {
    if (e.code !== "ENOENT") throw e;
  }
  if (entries.length) throw Object.assign(new Error(`${into} is not empty`), { code: "not_empty" });
  const head = await projectManifest(door, { review: true });
  mkdirSync(dir, { recursive: true, mode: 0o755 });
  const written = [];
  const wrong = [];
  await fetchProjectFiles(
    door,
    Object.keys(head.files),
    ({ path, exec }) =>
      inPlaceSink(dir, path, {
        exec,
        expect: null,
        onDone: ({ sha256 }) => (head.files[path]?.sha256 === sha256 ? written.push(path) : wrong.push(path)),
        onChanged: () => wrong.push(path),
      }),
    () => {},
    { generation: head.generation, review: true },
  );
  if (wrong.length) throw Object.assign(new Error(`${wrong.length} file(s) did not come back as the manifest named them: ${wrong.slice(0, 5).join(", ")}`), { code: "bad_frames" });
  return { root: head.root, generation: head.generation ?? null, into: dir, written };
}

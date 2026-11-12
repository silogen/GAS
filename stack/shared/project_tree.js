// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A developer's checkout in and out of a session (GAS #103).
//
// In: the session door's client, as the developer, sends the checkout's
// regular files and directories (links and special files are left out) to the
// gateway, which writes them into the work-root's directory before its first
// turn. From there each turn's lease is seeded as before.
//
// Out: the gateway lists the work head's files and serves them, leaving out
// what the sandbox's export refuses (isRefusedPath and isRefusedFile, the same
// rules as sandbox-helper's export.rs) and everything in a `.git` directory.
// The client, as the developer, writes what the agent changed into the
// checkout one file at a time (a temporary file, then a rename), so an editor
// keeps its watch and sees each change. It compares three versions: the
// baseline (what checkout and work last agreed on), the work head, and the
// checkout now. A file the developer changed since the baseline is never
// overwritten or deleted; it is reported as a conflict. A file only the
// developer has is never touched. Nothing is written through a link or into a
// path whose parent is not a real directory.
//
// Files travel in frames: one JSON header line { path, size, exec }, then
// `size` bytes; { end: true } closes the stream.

import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readSync,
  renameSync,
  rmdirSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { join } from "node:path";

/** Entries of a `.git` directory that git only reads as data (export.rs GIT_DATA). */
const GIT_DATA = ["HEAD", "ORIG_HEAD", "FETCH_HEAD", "MERGE_HEAD", "COMMIT_EDITMSG", "description", "index", "packed-refs", "objects", "refs", "logs"];
/** Directories whose contents configure tools that run commands (export.rs TOOL_CONFIG_DIRS). */
const TOOL_CONFIG_DIRS = [".claude", ".cursor", ".codex", ".gemini", ".devcontainer", ".vscode", ".idea"];
/** Top-level names of a lease directory that are the gateway's, not the work's. */
export const LEASE_OWN = ["inbox", "tmp", ".axis-tmp"];
const MAX_HEADER = 8192;
const NOFOLLOW = constants.O_NOFOLLOW ?? 0;

/** As export.rs: upper- then lowercasing folds a case-insensitive name. */
const fold = (name) => name.toUpperCase().toLowerCase();

/** `rel` split into its parts, or null when it is not a plain relative path. */
export function relativeParts(rel) {
  if (typeof rel !== "string" || !rel || rel.includes("\0") || rel.includes("\\")) return null;
  const parts = rel.split("/").filter((p) => p && p !== ".");
  if (!parts.length || parts.some((p) => p === "..") || rel.startsWith("/")) return null;
  return parts;
}

/** What the sandbox's export refuses at `rel` (export.rs is_refused_path). */
export function isRefusedPath(rel) {
  const parts = (relativeParts(rel) ?? []).map(fold);
  const last = parts.at(-1) ?? "";
  if ([".envrc", ".mcp.json", ".mise.toml"].includes(last) || last.endsWith(".code-workspace") || last.endsWith(".run.xml")) {
    return true;
  }
  if (parts.some((p) => TOOL_CONFIG_DIRS.includes(p))) return true;
  for (let i = 0; i + 1 < parts.length; i += 1) {
    if (parts[i] === ".git" && !GIT_DATA.some((d) => fold(d) === parts[i + 1])) return true;
  }
  return false;
}

/** A regular file named `.git` is a `gitdir:` redirect (export.rs is_refused_file). */
export function isRefusedFile(rel) {
  return fold((relativeParts(rel) ?? []).at(-1) ?? "") === ".git";
}

/** Whether `rel` may go from a work into a checkout: not refused by the
 *  export, not a `.git` redirect, nothing in a `.git` directory, and not one
 *  of the lease directory's own top-level names. */
export function mayLeaveWork(rel) {
  const parts = relativeParts(rel);
  if (!parts) return false;
  if (LEASE_OWN.includes(parts[0])) return false;
  if (parts.some((p) => fold(p) === ".git")) return false;
  return !isRefusedPath(rel) && !isRefusedFile(rel);
}

function hashFd(fd) {
  const hash = createHash("sha256");
  const buf = Buffer.alloc(1 << 20);
  let size = 0;
  for (let n; (n = readSync(fd, buf, 0, buf.length, null)) > 0; ) {
    hash.update(buf.subarray(0, n));
    size += n;
  }
  return { sha256: hash.digest("hex"), size };
}

/** sha256, size and executable bit of the regular file at `path`, never
 *  through a link; null when it is not one. */
export function fileFacts(path) {
  let fd;
  try {
    fd = openSync(path, constants.O_RDONLY | NOFOLLOW);
  } catch {
    return null;
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) return null;
    return { ...hashFd(fd), exec: (st.mode & 0o100) !== 0 };
  } finally {
    closeSync(fd);
  }
}

const byName = (a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0);

/**
 * The regular files below `root`, never following a link: Map rel -> { sha256,
 * size, exec }. `keep(rel, isDir)` decides what is walked (default: all);
 * `skipTop` names top-level entries left out. Links and special files go to
 * `skipped`. With `facts: false` nothing is read: { size, exec, mtimeMs, ino }.
 */
export function scanTree(root, { keep = () => true, skipTop = [], facts = true } = {}) {
  const files = new Map();
  const skipped = [];
  const walk = (rel) => {
    let entries;
    try {
      entries = readdirSync(rel ? join(root, rel) : root, { withFileTypes: true });
    } catch (e) {
      if (!rel && e.code === "ENOENT") return;
      throw e;
    }
    for (const entry of entries.sort(byName)) {
      if (!rel && skipTop.includes(entry.name)) {
        skipped.push(`${entry.name} (the gateway's own name)`);
        continue;
      }
      const child = rel ? `${rel}/${entry.name}` : entry.name;
      const st = lstatSync(join(root, child));
      if (st.isDirectory()) {
        if (keep(child, true)) walk(child);
      } else if (st.isFile()) {
        if (!keep(child, false)) continue;
        const f = facts
          ? fileFacts(join(root, child))
          : { size: st.size, exec: (st.mode & 0o100) !== 0, mtimeMs: st.mtimeMs, ino: st.ino };
        if (f) files.set(child, f);
      } else {
        skipped.push(`${child} (${st.isSymbolicLink() ? "symlink" : "not a regular file"})`);
      }
    }
  };
  walk("");
  return { files, skipped };
}

/** sha256 of the names, sizes and hashes in `files` (a scanTree map), never content. */
export function treeDigest(files) {
  const hash = createHash("sha256");
  for (const rel of [...files.keys()].sort()) {
    const f = files.get(rel);
    hash.update(`f ${rel} ${f.size} ${f.sha256 ?? ""}\n`);
  }
  return `sha256:${hash.digest("hex")}`;
}

function waitDrain(out) {
  return new Promise((resolve, reject) => {
    const done = () => {
      out.off("error", fail);
      resolve();
    };
    const fail = (e) => {
      out.off("drain", done);
      reject(e);
    };
    out.once("drain", done);
    out.once("error", fail);
  });
}

async function put(out, chunk) {
  if (!out.write(chunk)) await waitDrain(out);
}

/**
 * Writes the files `rels` below `root` to `out` as frames, then the end frame.
 * A file that is gone, or is no longer a regular file, goes as { path, gone:
 * true }. Returns { files, bytes }. Does not end `out`.
 */
export async function writeFrames(out, root, rels) {
  let files = 0;
  let bytes = 0;
  const buf = Buffer.alloc(1 << 20);
  for (const rel of rels) {
    let fd = null;
    try {
      fd = openSync(join(root, rel), constants.O_RDONLY | NOFOLLOW);
      const st = fstatSync(fd);
      if (!st.isFile()) throw Object.assign(new Error("not a regular file"), { code: "EINVAL" });
      await put(out, `${JSON.stringify({ path: rel, size: st.size, exec: (st.mode & 0o100) !== 0 })}\n`);
      let left = st.size;
      while (left > 0) {
        const n = readSync(fd, buf, 0, Math.min(buf.length, left), null);
        // A file that shrank while it was read is padded to its header's size.
        const chunk = n > 0 ? Buffer.from(buf.subarray(0, n)) : Buffer.alloc(left);
        await put(out, chunk);
        left -= chunk.length;
      }
      files += 1;
      bytes += st.size;
    } catch (e) {
      if (!["ENOENT", "ELOOP", "EINVAL", "ENOTDIR", "EISDIR"].includes(e.code)) throw e;
      await put(out, `${JSON.stringify({ path: rel, gone: true })}\n`);
    } finally {
      if (fd !== null) closeSync(fd);
    }
  }
  await put(out, `${JSON.stringify({ end: true, files, bytes })}\n`);
  return { files, bytes };
}

/**
 * Reads frames from `readable` until the end frame. For each file header,
 * `onFile(header)` returns a sink { write(buf), close(), abort() } (all
 * synchronous) or null to drop the file's bytes; a gone header calls
 * `onGone(path)`. Throws on a malformed or truncated stream, or past
 * `maxBytes` / `maxFiles`, after aborting the open sink.
 */
export async function readFrames(readable, { onFile, onGone = () => {}, maxBytes = Infinity, maxFiles = Infinity }) {
  let buf = Buffer.alloc(0);
  let cur = null;
  let files = 0;
  let bytes = 0;
  let ended = false;
  const fail = (message) => {
    throw Object.assign(new Error(message), { code: "bad_frames" });
  };
  try {
    for await (const chunk of readable) {
      if (ended) fail("bytes after the end frame");
      buf = buf.length ? Buffer.concat([buf, chunk]) : Buffer.from(chunk);
      while (buf.length && !ended) {
        if (!cur) {
          const nl = buf.indexOf(10);
          if (nl < 0) {
            if (buf.length > MAX_HEADER) fail("frame header too long");
            break;
          }
          let h;
          try {
            h = JSON.parse(buf.subarray(0, nl).toString("utf8"));
          } catch {
            fail("frame header is not JSON");
          }
          buf = buf.subarray(nl + 1);
          if (h?.end === true) {
            ended = true;
            if (buf.length) fail("bytes after the end frame");
            break;
          }
          if (!relativeParts(h?.path)) fail(`unsafe frame path ${JSON.stringify(h?.path)}`);
          if (h.gone === true) {
            onGone(h.path);
            continue;
          }
          if (!Number.isSafeInteger(h.size) || h.size < 0) fail(`bad frame size for ${h.path}`);
          files += 1;
          bytes += h.size;
          if (files > maxFiles) fail(`more than ${maxFiles} files`);
          if (bytes > maxBytes) fail(`more than ${maxBytes} bytes`);
          cur = { left: h.size, sink: onFile({ path: h.path, size: h.size, exec: h.exec === true }) };
        } else {
          const n = Math.min(cur.left, buf.length);
          cur.sink?.write(buf.subarray(0, n));
          buf = buf.subarray(n);
          cur.left -= n;
        }
        if (cur && cur.left === 0) {
          const done = cur;
          cur = null;
          done.sink?.close();
        }
      }
    }
    if (!ended) fail("the stream ended before its end frame");
    if (cur) fail("the stream ended inside a file");
  } catch (e) {
    cur?.sink?.abort?.();
    throw e;
  }
  return { files, bytes };
}

/** The parts of `rel` below `root` are real directories (made as needed with
 *  `create`): never a link or a file. Returns false when one is not. */
function realParents(root, parts, { create }) {
  let at = root;
  for (const part of parts.slice(0, -1)) {
    at = join(at, part);
    let st;
    try {
      st = lstatSync(at);
    } catch (e) {
      if (e.code !== "ENOENT") throw e;
      if (!create) return true;
      mkdirSync(at, { mode: 0o755 });
      continue;
    }
    if (!st.isDirectory()) return false;
  }
  return true;
}

/** What is at `rel` in `root` now: null (nothing), "blocked" (a parent is not
 *  a real directory, or it is not a regular file), or its fileFacts. */
export function localState(root, rel) {
  const parts = relativeParts(rel);
  if (!parts || !realParents(root, parts, { create: false })) return "blocked";
  let st;
  try {
    st = lstatSync(join(root, ...parts));
  } catch (e) {
    if (e.code === "ENOENT" || e.code === "ENOTDIR") return null;
    throw e;
  }
  if (!st.isFile()) return "blocked";
  return fileFacts(join(root, ...parts)) ?? "blocked";
}

/**
 * A sink that writes one file into `root` at `rel` beside its target, then
 * renames it over the target on close. `onDone(facts)` gets the written
 * file's sha256 and exec bit. Throws (before any write) when a parent is not
 * a real directory.
 */
export function inPlaceSink(root, rel, { exec, onDone }) {
  const parts = relativeParts(rel);
  if (!parts || !realParents(root, parts, { create: true })) {
    throw Object.assign(new Error(`${rel}: a parent is not a directory`), { code: "path_blocked" });
  }
  const target = join(root, ...parts);
  const tmp = join(root, ...parts.slice(0, -1), `.${parts.at(-1)}.gas-${randomBytes(4).toString("hex")}`);
  const fd = openSync(tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | NOFOLLOW, exec ? 0o755 : 0o644);
  const hash = createHash("sha256");
  let open = true;
  const drop = () => {
    if (open) closeSync(fd);
    open = false;
    try {
      unlinkSync(tmp);
    } catch {
      /* gone */
    }
  };
  return {
    write(chunk) {
      hash.update(chunk);
      for (let off = 0; off < chunk.length; ) off += writeSync(fd, chunk, off, chunk.length - off);
    },
    close() {
      closeSync(fd);
      open = false;
      try {
        renameSync(tmp, target);
      } catch (e) {
        drop();
        throw e;
      }
      onDone({ sha256: hash.digest("hex"), exec });
    },
    abort: drop,
  };
}

/** Removes the directories above `rel` in `root` that are left empty. */
function pruneEmpty(root, parts) {
  for (let i = parts.length - 1; i > 0; i -= 1) {
    try {
      rmdirSync(join(root, ...parts.slice(0, i)));
    } catch {
      return;
    }
  }
}

/**
 * Plans what a pull changes in `checkout`, given the work head's `remote`
 * (rel -> { sha256, exec }) and the `baseline` (rel -> { sha256, exec }).
 * Returns { write: [rel], remove: [rel], conflicts: [{ path, reason }],
 * baseline } where baseline already holds what agrees without a change.
 */
export function planPull({ checkout, remote, baseline }) {
  const next = { ...baseline };
  const write = [];
  const remove = [];
  const conflicts = [];
  for (const [rel, r] of Object.entries(remote)) {
    if (!mayLeaveWork(rel)) continue;
    const b = baseline[rel];
    if (b && b.sha256 === r.sha256 && b.exec === r.exec) continue;
    const local = localState(checkout, rel);
    if (local === "blocked") {
      conflicts.push({ path: rel, reason: "path_blocked" });
    } else if (local && local.sha256 === r.sha256) {
      next[rel] = { sha256: r.sha256, exec: local.exec };
    } else if (b ? local && local.sha256 === b.sha256 : local === null) {
      write.push(rel);
    } else if (b && local === null) {
      conflicts.push({ path: rel, reason: "deleted_in_checkout" });
    } else {
      conflicts.push({ path: rel, reason: b ? "changed_in_checkout" : "exists_in_checkout" });
    }
  }
  for (const [rel, b] of Object.entries(baseline)) {
    if (remote[rel]) continue;
    const local = localState(checkout, rel);
    if (local === null) delete next[rel];
    else if (local !== "blocked" && local.sha256 === b.sha256) remove.push(rel);
    else {
      conflicts.push({ path: rel, reason: "changed_in_checkout" });
      delete next[rel];
    }
  }
  return { write, remove, conflicts, baseline: next };
}

/**
 * One pull: plans against the checkout, fetches the files to write with
 * `fetch(rels, onFile, onGone)` (frames), writes each in place, removes what
 * the work deleted. Returns { written: [rel], removed: [rel], conflicts,
 * baseline }.
 */
export async function pullInto({ checkout, remote, baseline, fetch }) {
  const plan = planPull({ checkout, remote, baseline });
  const written = [];
  const conflicts = [...plan.conflicts];
  const next = plan.baseline;
  if (plan.write.length) {
    const wanted = new Set(plan.write);
    await fetch(
      plan.write,
      ({ path, exec }) => {
        if (!wanted.has(path)) return null;
        wanted.delete(path);
        try {
          return inPlaceSink(checkout, path, {
            exec,
            onDone: (facts) => {
              next[path] = facts;
              written.push(path);
            },
          });
        } catch (e) {
          if (e.code !== "path_blocked") throw e;
          conflicts.push({ path, reason: "path_blocked" });
          return null;
        }
      },
      (path) => wanted.delete(path),
    );
  }
  const removed = [];
  for (const rel of plan.remove) {
    const parts = relativeParts(rel);
    if (localState(checkout, rel) === "blocked") continue;
    try {
      unlinkSync(join(checkout, ...parts));
    } catch (e) {
      if (e.code !== "ENOENT") throw e;
    }
    delete next[rel];
    removed.push(rel);
    pruneEmpty(checkout, parts);
  }
  return { written, removed, conflicts, baseline: next };
}

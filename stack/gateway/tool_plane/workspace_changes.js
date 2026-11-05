// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What a subagent changed, handed back to the turn that delegated to it. The
// subagent works on a copy of that turn's files (workspace_seed.js). When it
// answers, the files it added or modified are copied into the turn's inbox/,
// with a CHANGES.json that also lists what it deleted, and the turn takes them
// or not with its own run, under its own envelope. Like a seed, a delivery is
// regular files only. inbox/ is never synced back from a sandbox, so a lease
// cannot forge one.

import { createHash } from "node:crypto";
import { closeSync, copyFileSync, lstatSync, mkdirSync, openSync, readdirSync, readSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

import { inboxPath } from "../../shared/state_namespace.js";
import { SEED_SKIP } from "./workspace_seed.js";

export const DEFAULT_CHANGES_BYTES = 64 * 1024 * 1024;
export const DEFAULT_CHANGES_FILES = 5000;
/** What a seed skips, and the TMPDIR AXIS keeps in a lease directory during a call. */
export const CHANGES_SKIP = [...SEED_SKIP, ".axis-tmp"];

function fileDigest(path) {
  const hash = createHash("sha256");
  const buf = Buffer.alloc(1 << 20);
  const fd = openSync(path, "r");
  try {
    for (let n; (n = readSync(fd, buf, 0, buf.length, null)) > 0; ) hash.update(buf.subarray(0, n));
  } finally {
    closeSync(fd);
  }
  return hash.digest("hex");
}

/** relative path → { size, sha256 } for the regular files below `dir`, top-level
 *  `skip` names and links left out. A missing `dir` is empty. */
export function treeManifest(dir, { skip = CHANGES_SKIP } = {}) {
  const out = new Map();
  const walk = (rel) => {
    let entries;
    try {
      entries = readdirSync(join(dir, rel), { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (!rel && skip.includes(entry.name)) continue;
      const child = rel ? `${rel}/${entry.name}` : entry.name;
      const st = lstatSync(join(dir, child));
      if (st.isDirectory()) walk(child);
      else if (st.isFile()) out.set(child, { size: st.size, sha256: fileDigest(join(dir, child)) });
    }
  };
  walk("");
  return out;
}

/** What `after` added, modified and deleted against `before` (both treeManifest). */
export function changesBetween(before, after) {
  const added = [];
  const modified = [];
  const deleted = [];
  for (const [rel, file] of after) {
    const was = before.get(rel);
    if (!was) added.push(rel);
    else if (was.sha256 !== file.sha256) modified.push(rel);
  }
  for (const rel of before.keys()) if (!after.has(rel)) deleted.push(rel);
  return { added: added.sort(), modified: modified.sort(), deleted: deleted.sort() };
}

export const hasChanges = (c) => Boolean(c && (c.added.length || c.modified.length || c.deleted.length));

/** The changed paths whose file in `dir` is no longer what `before` recorded:
 *  the delegating turn changed them too while the subagent worked. */
export function changedSince(dir, before, changes) {
  const out = [];
  for (const rel of [...changes.added, ...changes.modified, ...changes.deleted]) {
    const was = before.get(rel) ?? null;
    let now = null;
    try {
      const st = lstatSync(join(dir, rel));
      now = st.isFile() ? fileDigest(join(dir, rel)) : "not a file";
    } catch {
      now = null;
    }
    if ((was?.sha256 ?? null) !== now) out.push(rel);
  }
  return out.sort();
}

/**
 * Copies the added and modified files below `fromDir` into the inbox of
 * `toLease`, as inbox/<name>/files/<path>, and writes inbox/<name>/CHANGES.json
 * (`meta`, the three lists, and whether the files are there). Past `maxBytes`
 * or `maxFiles`, only CHANGES.json. Returns { dir, files, bytes, included }, dir
 * relative to the lease's workspace, or null when the lease has none.
 */
export function deliverChanges({
  stateRoot,
  toLease,
  fromDir,
  name,
  changes,
  meta = {},
  maxBytes = DEFAULT_CHANGES_BYTES,
  maxFiles = DEFAULT_CHANGES_FILES,
}) {
  const inbox = inboxPath(stateRoot, toLease);
  if (!inbox) return null;
  const base = join(inbox, name);
  const copied = [...changes.added, ...changes.modified];
  const bytes = copied.reduce((n, rel) => n + lstatSync(join(fromDir, rel)).size, 0);
  const included = bytes <= maxBytes && copied.length <= maxFiles;
  mkdirSync(base, { recursive: true });
  if (included) {
    for (const rel of copied) {
      const to = join(base, "files", rel);
      mkdirSync(dirname(to), { recursive: true });
      copyFileSync(join(fromDir, rel), to);
    }
  }
  writeFileSync(
    join(base, "CHANGES.json"),
    `${JSON.stringify({ ...meta, ...changes, bytes, files_included: included }, null, 2)}\n`,
  );
  return { dir: `inbox/${name}`, files: copied.length, bytes, included };
}

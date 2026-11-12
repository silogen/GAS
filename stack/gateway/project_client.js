// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The developer's side of a checkout in and out of a session (GAS #103): runs
// as the developer, so only the developer's account writes the checkout, and
// reaches the gateway only through the session door.
//
// bringIn sends the checkout (links and special files left out; top-level
// inbox/ and tmp/ are the gateway's names and stay behind) and records the
// baseline: what the checkout and the work agree on. pull writes what the work
// head changed since into the checkout in place (shared/project_tree.js
// pullInto) and moves the baseline on. The baseline is the developer's, at
// $XDG_STATE_HOME/gas/projects/<sha256 of the checkout's path>.json
// (~/.local/state without XDG_STATE_HOME), and names the work it belongs to.

import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, realpathSync, renameSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

import { fetchProjectFiles, projectManifest, sendProject } from "./session_door.js";
import { LEASE_OWN, mayLeaveWork, pullInto, scanTree } from "../shared/project_tree.js";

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

/**
 * Sends `checkout` to the session's work-root. Resolves { sent, skipped, root }
 * on success; when the work already has files and this checkout's baseline
 * names that work, { resumed: true, root } and nothing is sent. Rejects with
 * the door's refusal otherwise (work_not_empty, work_started, no_work).
 */
export async function bringIn(door, checkout, { env = process.env } = {}) {
  const { files, skipped } = scanTree(checkout, { skipTop: LEASE_OWN });
  let sent;
  try {
    sent = await sendProject(door, checkout, [...files.keys()]);
  } catch (e) {
    if (e.code !== "work_not_empty" && e.code !== "work_started") throw e;
    const saved = loadBaseline(checkout, env);
    const { root } = await projectManifest(door);
    if (saved?.root === root) return { resumed: true, root };
    throw Object.assign(new Error(`${e.message}; this checkout was never brought into ${root}`), { code: e.code });
  }
  const baseline = factsOf([...files].filter(([rel]) => mayLeaveWork(rel)));
  saveBaseline(checkout, { root: sent.lease_id, files: baseline }, env);
  return { sent, skipped: [...skipped, ...(sent.skipped ?? [])], root: sent.lease_id };
}

/**
 * One pull from the work head into `checkout`. Resolves { root, lease_id,
 * written, removed, conflicts }. Rejects with code no_baseline when this
 * checkout was not brought into the session's work.
 */
export async function pull(door, checkout, { env = process.env } = {}) {
  const head = await projectManifest(door);
  const saved = loadBaseline(checkout, env);
  if (!saved || saved.root !== head.root) {
    throw Object.assign(new Error(`this checkout was not brought into ${head.root} (start with --project)`), { code: "no_baseline" });
  }
  const done = await pullInto({
    checkout,
    remote: head.files,
    baseline: saved.files,
    fetch: (rels, onFile, onGone) => fetchProjectFiles(door, rels, onFile, onGone),
  });
  saveBaseline(checkout, { root: head.root, files: done.baseline }, env);
  return { root: head.root, lease_id: head.lease_id, written: done.written, removed: done.removed, conflicts: done.conflicts };
}

/**
 * Pulls every `everyMs` until `signal` aborts. `report(result)` gets each
 * pull that changed something or found a conflict it had not reported yet;
 * `fail(error)` each failed pull (the loop goes on).
 */
export async function watch(door, checkout, { everyMs = 1000, signal, report = () => {}, fail = () => {}, env = process.env } = {}) {
  const told = new Set();
  while (!signal?.aborted) {
    try {
      const r = await pull(door, checkout, { env });
      const fresh = r.conflicts.filter((c) => !told.has(`${c.path}\0${c.reason}`));
      for (const c of fresh) told.add(`${c.path}\0${c.reason}`);
      if (r.written.length || r.removed.length || fresh.length) report({ ...r, conflicts: fresh });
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

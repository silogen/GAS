// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The commit at a sync point (GAS_NATIVE_FILE_TOOLS=staged): what the harness
// changed in its view since the last commit, each change justified by the
// native calls announced for its file (native_check.js), then applied to the
// lease by the runner's apply step. The direction is from change to
// justification: every change must be justified, not every call matched.
//
//   a change its file's calls explain     applied, from the bytes the scan kept
//   a lease file a call changed since     a conflict: not applied, the view's
//     the view's copy                       copy reset, the model told
//   a baseline path (the harness's own)   taken as the view's, never applied
//   anything else                          divergence: nothing is applied

import { followsFrom, textOf } from "./native_check.js";

/** Files the harness writes for itself in the project, which never reach
 *  the lease. A policy object with an owner comes with the gate. */
export const DEFAULT_BASELINE = Object.freeze([".claude/settings.local.json"]);

const decode = (b64) => (b64 === null || b64 === undefined ? null : Buffer.from(b64, "base64"));

/**
 * The commit's decision on a scan.
 * @param {{
 *   scan: { changes: Array<{ path: string, before?: { hash: string }, after?: { hash: string }, refused?: boolean }>, irregular: Array<{ path: string, kind: string }> },
 *   files: Map<string, { after: Buffer|null, lease: { hash: string, bytes: Buffer|null }|null }>,
 *   calls: Array<{ id: string, tool: string, path: string, input: object, status: "done"|"failed" }>,
 *   baseline?: readonly string[],
 * }} args  calls: the native writes announced since the last commit, in order,
 *   each with Claude Code's reported outcome.
 * @returns {{ apply: Array<{ path: string, expect: string|null, after: string|null }>,
 *   baseline: string[], conflicts: Array<{ path: string, ids: string[] }>,
 *   divergence: Array<{ path: string, why: string }> }}
 */
export function justify({ scan, files, calls, baseline = DEFAULT_BASELINE }) {
  const apply = [];
  const accepted = [];
  const conflicts = [];
  const divergence = scan.irregular.map((i) => ({ path: i.path, why: `a ${i.kind} in the view, which no native file tool makes` }));
  const byPath = new Map();
  for (const call of calls) byPath.set(call.path, [...(byPath.get(call.path) ?? []), call]);
  const changed = new Set();
  for (const change of scan.changes) {
    changed.add(change.path);
    if (change.refused) {
      if (baseline.includes(change.path)) accepted.push(change.path);
      else divergence.push({ path: change.path, why: "a path GAS never syncs, changed with no call announced" });
      continue;
    }
    const done = (byPath.get(change.path) ?? []).filter((c) => c.status === "done");
    if (!done.length) {
      divergence.push({ path: change.path, why: "changed with no call announced" });
      continue;
    }
    const file = files.get(change.path);
    const expect = change.before?.hash ?? null;
    const entry = { path: change.path, expect, after: change.after?.hash ?? null };
    if ((file?.lease?.hash ?? null) !== expect) {
      conflicts.push({ path: change.path, ids: done.map((c) => c.id) });
      apply.push(entry);
      continue;
    }
    const why = check(file?.lease?.bytes ?? null, done, change.after ? file?.after : null);
    if (why) divergence.push({ path: change.path, why });
    else apply.push(entry);
  }
  for (const [path, pathCalls] of byPath) {
    const done = pathCalls.filter((c) => c.status === "done");
    if (changed.has(path) || !done.length) continue;
    const bytes = files.get(path)?.lease?.bytes ?? null;
    const why = check(bytes, done, bytes);
    if (why) divergence.push({ path, why: `reported done, but the file did not change: ${why}` });
  }
  apply.sort((a, b) => a.path.localeCompare(b.path));
  return { apply, baseline: accepted, conflicts, divergence };
}

/** Why `after` does not follow from `before` by `calls`, or null when it does. */
function check(before, calls, after) {
  if (after === undefined) return "the scan kept no bytes of it";
  const base = textOf(before);
  const observed = textOf(after);
  if (base === undefined || observed === undefined) {
    const last = calls.at(-1);
    const written = last?.tool === "Write" && typeof last.input?.content === "string" && after && Buffer.from(last.input.content, "utf8").equals(after);
    return written ? null : "not text, so the calls cannot be checked against it";
  }
  const r = followsFrom(base, calls.map((c) => ({ tool: c.tool, input: c.input })), observed);
  return r.ok ? null : r.how;
}

/**
 * One commit through the session sandbox (its viewScan, viewRead and
 * viewApply): scan, read, justify, and apply when nothing diverged.
 * @returns {Promise<{ scan: object, decision: object, apply: object|null }>} apply is
 *   the runner's report, null when there was divergence and nothing was applied.
 */
export async function commitView(sandbox, { lease, calls, baseline = DEFAULT_BASELINE, policy }) {
  const scan = await sandbox.viewScan();
  const paths = [...new Set([...scan.changes.filter((c) => !c.refused).map((c) => c.path), ...calls.map((c) => c.path)])].sort();
  const read = paths.length ? await sandbox.viewRead({ lease, scanId: scan.scan_id, paths }) : [];
  const files = new Map(
    read.map((f) => [f.path, { after: decode(f.after), lease: f.lease ? { hash: f.lease.hash, bytes: decode(f.lease.bytes) } : null }]),
  );
  const decision = justify({ scan, files, calls, baseline });
  if (decision.divergence.length) return { scan, decision, apply: null };
  if (!decision.apply.length && !decision.baseline.length) return { scan, decision, apply: { applied: [], conflicts: [], baseline: [], duration_ms: 0 } };
  const apply = await sandbox.viewApply({ lease, scanId: scan.scan_id, entries: decision.apply, baseline: decision.baseline, policy });
  return { scan, decision, apply };
}

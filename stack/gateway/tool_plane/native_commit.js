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
//   a change with no call, back to a      a rewind (Claude Code's own): judged,
//     state the file held this session      then applied, or its view copy reset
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
 *   states?: Map<string, Array<{ hash: string|null, executable?: boolean, lease: string }>>,
 *   lease?: string|null,
 * }} args  calls: the native writes announced since the last commit, in order,
 *   each with Claude Code's reported outcome. states: each file's states this
 *   session, with the lease each was held under (hash null: no file), the
 *   rewind targets; lease: the lease this commit applies to.
 * @returns {{ apply: Array<{ path: string, expect: string|null, after: string|null }>,
 *   baseline: string[], conflicts: Array<{ path: string, ids: string[] }>,
 *   rewinds: Array<{ path: string, expect: string|null, after: string|null, current: boolean }>,
 *   divergence: Array<{ path: string, why: string }> }}  current: a state
 *   this lease held, not only an earlier one.
 */
export function justify({ scan, files, calls, baseline = DEFAULT_BASELINE, states = new Map(), lease = null }) {
  const apply = [];
  const accepted = [];
  const conflicts = [];
  const rewinds = [];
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
    const file = files.get(change.path);
    const expect = change.before?.hash ?? null;
    const entry = { path: change.path, expect, after: change.after?.hash ?? null };
    const pathCalls = byPath.get(change.path) ?? [];
    if (!pathCalls.length) {
      const held = heldBefore(change, states.get(change.path));
      if (!held.length) divergence.push({ path: change.path, why: "changed with no call announced, and to no state it held this session" });
      else if (change.after && !file?.after) divergence.push({ path: change.path, why: "a rewind the scan kept no bytes of" });
      else rewinds.push({ ...entry, current: held.some((s) => s.lease === lease) });
      continue;
    }
    const done = pathCalls.filter((c) => c.status === "done");
    if (!done.length) {
      divergence.push({ path: change.path, why: "changed, though each call announced for it was reported failed" });
      continue;
    }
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
  return { apply, baseline: accepted, conflicts, rewinds, divergence };
}

/** The states `change` takes its file back to that it held this session.
 *  A file gone goes back to before it was made. */
function heldBefore(change, states = []) {
  const after = change.after ?? null;
  return states.filter((s) => (after === null ? s.hash === null : s.hash === after.hash && Boolean(s.executable) === Boolean(after.executable)));
}

const currentOnly = async ({ current }) => (current ? { allow: true } : { allow: false, reason: "a state from an earlier lease, with nothing to judge it again" });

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
 * viewApply): scan, read, justify, judge each rewind (`judgeRewind`, given
 * { id, path, content, current }; content null for a file gone), and apply
 * when nothing diverged. A refused rewind is never divergence: its view copy
 * is reset to the lease's.
 * @returns {Promise<{ scan: object, decision: object, rewound: string[],
 *   refused: Array<{ path: string, reason: string }>, apply: object|null }>} apply is
 *   the runner's report, null when there was divergence and nothing was applied.
 */
export async function commitView(sandbox, { lease, calls, baseline = DEFAULT_BASELINE, policy, states, judgeRewind = currentOnly }) {
  const scan = await sandbox.viewScan();
  const paths = [...new Set([...scan.changes.filter((c) => !c.refused).map((c) => c.path), ...calls.map((c) => c.path)])].sort();
  const read = paths.length ? await sandbox.viewRead({ lease, scanId: scan.scan_id, paths }) : [];
  const files = new Map(
    read.map((f) => [f.path, { after: decode(f.after), lease: f.lease ? { hash: f.lease.hash, bytes: decode(f.lease.bytes) } : null }]),
  );
  const decision = justify({ scan, files, calls, baseline, states, lease });
  if (decision.divergence.length) return { scan, decision, rewound: [], refused: [], apply: null };
  const entries = [...decision.apply];
  const rewound = [];
  const refused = [];
  for (const r of decision.rewinds) {
    const after = files.get(r.path)?.after ?? null;
    const v = await judgeRewind({ id: `gas-rewind:${scan.scan_id}:${r.path}`, path: r.path, content: r.after === null ? null : after.toString("utf8"), current: r.current });
    if (v.allow) {
      entries.push({ path: r.path, expect: r.expect, after: r.after });
      rewound.push(r.path);
    } else {
      refused.push({ path: r.path, reason: v.reason });
    }
  }
  entries.sort((a, b) => a.path.localeCompare(b.path));
  const reset = refused.map((r) => r.path);
  if (!entries.length && !decision.baseline.length && !reset.length) {
    return { scan, decision, rewound, refused, apply: { applied: [], conflicts: [], baseline: [], reset: [], duration_ms: 0 } };
  }
  const apply = await sandbox.viewApply({ lease, scanId: scan.scan_id, entries, baseline: decision.baseline, reset, policy });
  return { scan, decision, rewound, refused, apply };
}

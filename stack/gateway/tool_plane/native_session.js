// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// One session's native file calls between commits, and its sync points
// (GAS_NATIVE_FILE_TOOLS=staged). Each native write the hold releases joins
// its file's chain; Claude Code's next requests say whether it was done. A
// main-loop request (one that offers tools) that carries a result for every
// call announced is a sync point: the commit runs there, before the request
// goes upstream (native_commit.js). A side request never commits: one sent
// while an Edit is still writing would see half a file.
//
// After a commit, the result of each call whose file was a conflict is
// rewritten, in that request and every later one, to an error that tells the
// model the edit was not kept and the file must be read again. Divergence
// stops the session: every later request is refused with why.

import { commitView, DEFAULT_BASELINE } from "./native_commit.js";
import { GUEST_PROJECT_PATH } from "./native_files.js";

const WRITES = new Set(["Edit", "Write"]);

/** What the model reads when its edit was not kept (checked in Phase 0,
 *  check 10: the model reads the file again rather than retrying). */
export const conflictText = (path) =>
  `GAS did not keep this edit: a command changed ${path} after you read it, so the file is not what you edited. Read ${path} again, then make your edit on what it holds now.`;

/** Why the session stopped, for the refusal of each later request. */
export const divergenceText = (divergence) =>
  `GAS stopped this session: files in ${GUEST_PROJECT_PATH} changed in a way no announced file call explains (${divergence
    .slice(0, 5)
    .map((d) => `${d.path}: ${d.why}`)
    .join("; ")}${divergence.length > 5 ? `; and ${divergence.length - 5} more` : ""}). Nothing from that point was kept.`;

/** The ledger's record of one commit (`sync`'s outcome), or null when it
 *  changed, took and refused nothing. Paths and hashes, never content. */
export function commitRecord(outcome) {
  const ids = (path) => (outcome.calls ?? []).filter((c) => c.path === path).map((c) => c.id);
  const changes = new Map((outcome.scan?.changes ?? []).map((c) => [c.path, c]));
  const record = {
    scan_id: outcome.scan?.scan_id ?? null,
    applied: (outcome.apply?.applied ?? []).map((path) => ({
      path,
      before: changes.get(path)?.before?.hash ?? null,
      after: changes.get(path)?.after?.hash ?? null,
      tool_use_ids: ids(path),
    })),
    conflicts: (outcome.apply?.conflicts ?? []).map((c) => ({ path: c.path, tool_use_ids: ids(c.path) })),
    baseline: outcome.apply?.baseline ?? [],
    divergence: outcome.apply === null ? (outcome.decision?.divergence ?? []) : [],
    applied_by: "tool_user",
  };
  return record.applied.length || record.conflicts.length || record.baseline.length || record.divergence.length ? record : null;
}

const resultsIn = (body) =>
  (Array.isArray(body?.messages) ? body.messages : [])
    .filter((m) => m?.role === "user" && Array.isArray(m.content))
    .flatMap((m) => m.content)
    .filter((b) => b?.type === "tool_result" && typeof b.tool_use_id === "string");

/**
 * @param {{ commit?: typeof commitView, baseline?: readonly string[], projectPath?: string }} [options]
 */
export function createNativeSession({ commit = commitView, baseline = DEFAULT_BASELINE, projectPath = GUEST_PROJECT_PATH } = {}) {
  /** Announced writes since the last commit, in order. */
  let pending = [];
  /** Each conflicted call's result, by id, as every later request carries it. */
  const conflicted = new Map();
  let stopped = null;

  return {
    get stopped() {
      return stopped;
    },
    pending: () => pending.map((p) => ({ ...p })),

    /** The hold's verdicts on one response: each released native write. */
    announce(calls) {
      for (const c of calls) {
        if (c.allow && WRITES.has(c.name) && typeof c.path === "string" && c.input) {
          pending.push({ id: c.id, tool: c.name, path: c.path, input: c.input, status: "announced" });
        }
      }
    },

    /** Claude Code's results in a request: each announced call done or failed. */
    observe(body) {
      const results = new Map(resultsIn(body).map((r) => [r.tool_use_id, r]));
      for (const p of pending) {
        const r = p.status === "announced" ? results.get(p.id) : null;
        if (r) p.status = r.is_error ? "failed" : "done";
      }
    },

    /** A main-loop request that carries a result for every call announced. */
    isSyncPoint(body) {
      return Array.isArray(body?.tools) && body.tools.length > 0 && pending.every((p) => p.status !== "announced");
    },

    /** The commit, through `sandbox` on the lease directory `lease`.
     *  @returns {Promise<object>} commitView's outcome, the conflicted ids added. */
    async sync(sandbox, lease, { policy } = {}) {
      const calls = pending.filter((p) => p.status !== "announced");
      const outcome = await commit(sandbox, { lease, calls, baseline, policy });
      if (outcome.apply === null) {
        stopped = outcome.decision.divergence;
        return { ...outcome, calls, conflicted: [] };
      }
      const ids = [];
      for (const c of outcome.apply.conflicts ?? []) {
        for (const p of calls) {
          if (p.path === c.path && p.status === "done") {
            conflicted.set(p.id, conflictText(`${projectPath}/${p.path}`));
            ids.push(p.id);
          }
        }
      }
      pending = pending.filter((p) => p.status === "announced");
      return { ...outcome, calls, conflicted: ids };
    },

    /** Each conflicted call's result, rewritten to the conflict's error, in
     *  `body`. Returns how many were. */
    rewrite(body) {
      let n = 0;
      for (const r of resultsIn(body)) {
        const text = conflicted.get(r.tool_use_id);
        if (text && (r.content !== text || r.is_error !== true)) {
          r.content = text;
          r.is_error = true;
          n += 1;
        }
      }
      return n;
    },
  };
}

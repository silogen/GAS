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
//
// Each commit that applies records every state its files held, with the
// lease: the targets of Claude Code's rewind, which the commit takes as a
// revert. A rewind not kept (refused, or a command changed the file since)
// has no call whose result could say so, so the model is told in a note
// added to the user message of the request that committed it, in that
// request and every later one that still carries the message.

import { commitView, DEFAULT_BASELINE } from "./native_commit.js";
import { GUEST_PROJECT_PATH } from "./native_files.js";

const WRITES = new Set(["Edit", "Write"]);

/** What the model reads when its edit was not kept (checked in Phase 0,
 *  check 10: the model reads the file again rather than retrying). */
export const conflictText = (path) =>
  `GAS did not keep this edit: a command changed ${path} after you read it, so the file is not what you edited. Read ${path} again, then make your edit on what it holds now.`;

/** What the model reads when a rewind of `path` was refused. */
export const rewindRefusedText = (path, reason) =>
  `GAS did not keep the rewind of ${path}: ${reason} It holds what it held before the rewind; read it again before you change it.`;

/** What the model reads when a command changed `path` before its rewind was kept. */
export const rewindConflictText = (path) =>
  `GAS did not keep the rewind of ${path}: a command changed it since it was last kept, so it holds what that command left. Read it again before you change it.`;

/** Why the session stopped when AXIS refused the apply: a call was judged
 *  before it ran, so this is a fault in GAS, never the model's. */
export const applyRefusedText = (why) =>
  `GAS stopped this session: writing the files the harness changed into the lease was refused (${why}). Each change had been judged first, so this is a fault in GAS, recorded for its maintainers. Nothing from that point was kept.`;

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
  const rewound = new Set(outcome.rewound ?? []);
  const provenance = (path) => (rewound.has(path) ? "rewind" : "call");
  const changes = new Map((outcome.scan?.changes ?? []).map((c) => [c.path, c]));
  const record = {
    scan_id: outcome.scan?.scan_id ?? null,
    applied: (outcome.apply?.applied ?? []).map((path) => ({
      path,
      before: changes.get(path)?.before?.hash ?? null,
      after: changes.get(path)?.after?.hash ?? null,
      provenance: provenance(path),
      tool_use_ids: ids(path),
    })),
    conflicts: (outcome.apply?.conflicts ?? []).map((c) => ({ path: c.path, provenance: provenance(c.path), tool_use_ids: ids(c.path) })),
    rewinds_refused: outcome.refused ?? [],
    baseline: outcome.apply?.baseline ?? [],
    divergence: outcome.apply === null ? (outcome.decision?.divergence ?? []) : [],
    ...(outcome.apply_refused ? { apply_refused: outcome.apply_refused } : {}),
    applied_by: "tool_user",
  };
  const any =
    record.applied.length || record.conflicts.length || record.rewinds_refused.length || record.baseline.length || record.divergence.length || record.apply_refused;
  return any ? record : null;
}

/** A user message's content as Claude Code sends it again in later
 *  requests: the cache markers it moves from message to message left out. */
const fingerprint = (content) =>
  JSON.stringify(typeof content === "string" ? [{ type: "text", text: content }] : content, (key, value) => (key === "cache_control" ? undefined : value));

const resultsIn = (body) =>
  (Array.isArray(body?.messages) ? body.messages : [])
    .filter((m) => m?.role === "user" && Array.isArray(m.content))
    .flatMap((m) => m.content)
    .filter((b) => b?.type === "tool_result" && typeof b.tool_use_id === "string");

/**
 * @param {{ commit?: typeof commitView, baseline?: readonly string[], projectPath?: string,
 *   judgeRewind?: (rewind: { id: string, path: string, content: string|null, current: boolean }) => Promise<{ allow: boolean, reason?: string }> }} [options]
 *   judgeRewind: the verdict on a rewind (native_files.js judgeRewind); without
 *   it, only a state the commit's lease held is taken.
 */
export function createNativeSession({ commit = commitView, baseline = DEFAULT_BASELINE, projectPath = GUEST_PROJECT_PATH, judgeRewind } = {}) {
  /** Announced writes since the last commit, in order. */
  let pending = [];
  /** Each conflicted call's result, by id, as every later request carries it. */
  const conflicted = new Map();
  /** Each file's states this session: { hash (null: no file), executable, lease }. */
  const states = new Map();
  /** Notes for the model, each on the user message it was first added to. */
  const notes = [];
  let stopped = null;
  let applyRefused = null;

  const record = (path, file, lease) => {
    const state = { hash: file?.hash ?? null, executable: Boolean(file?.executable), lease };
    const list = states.get(path) ?? [];
    if (!list.some((s) => s.hash === state.hash && s.executable === state.executable && s.lease === lease)) states.set(path, [...list, state]);
  };

  return {
    /** The divergence that stopped the session, or null. */
    get stopped() {
      return stopped;
    },
    /** Why every later request is refused: divergence, or the apply refused. */
    get stopText() {
      if (applyRefused) return applyRefusedText(applyRefused);
      return stopped ? divergenceText(stopped) : null;
    },
    /** Stops the session: the apply (or what it needs) was refused. */
    failApply(why) {
      applyRefused ??= why;
    },
    pending: () => pending.map((p) => ({ ...p })),
    /** The states `path` held this session, oldest first. */
    held: (path) => (states.get(path) ?? []).map((s) => ({ ...s })),
    /** A state a file held under `lease` that no commit applied (a copy back). */
    record,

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

    /** The commit, through `sandbox` on the lease directory `lease`; `body`
     *  is the request it runs for, where a note about a rewind goes.
     *  @returns {Promise<object>} commitView's outcome, the conflicted ids and
     *  the notes added. */
    async sync(sandbox, lease, { policy, body } = {}) {
      const calls = pending.filter((p) => p.status !== "announced");
      let outcome;
      try {
        outcome = await commit(sandbox, { lease, calls, baseline, policy, states, ...(judgeRewind ? { judgeRewind } : {}) });
      } catch (e) {
        if (!/apply_refused/.test(String(e?.message))) throw e;
        applyRefused ??= String(e.message);
        return { scan: null, decision: { divergence: [] }, apply: null, apply_refused: applyRefused, calls, conflicted: [], told: [] };
      }
      if (outcome.apply === null) {
        stopped = outcome.decision.divergence;
        return { ...outcome, calls, conflicted: [], told: [] };
      }
      const changes = new Map((outcome.scan?.changes ?? []).map((c) => [c.path, c]));
      for (const path of outcome.apply.applied ?? []) {
        record(path, changes.get(path)?.before ?? null, lease);
        record(path, changes.get(path)?.after ?? null, lease);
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
      const rewound = new Set(outcome.rewound ?? []);
      const told = [
        ...(outcome.refused ?? []).map((r) => rewindRefusedText(`${projectPath}/${r.path}`, r.reason)),
        ...(outcome.apply.conflicts ?? []).filter((c) => rewound.has(c.path)).map((c) => rewindConflictText(`${projectPath}/${c.path}`)),
      ];
      const messages = Array.isArray(body?.messages) ? body.messages : [];
      const index = messages.findLastIndex((m) => m?.role === "user");
      if (told.length && index >= 0) notes.push({ index, fingerprint: fingerprint(messages[index].content), text: told.join("\n") });
      pending = pending.filter((p) => p.status === "announced");
      return { ...outcome, calls, conflicted: ids, told };
    },

    /** Every call since the last commit, not kept (its lease ended first):
     *  each result, now or when it comes, rewritten to `text(path)`, the path
     *  as the model knows it. Returns the calls dropped. */
    drop(text) {
      const dropped = pending.map((p) => ({ id: p.id, path: p.path }));
      for (const p of pending) conflicted.set(p.id, text(`${projectPath}/${p.path}`));
      pending = [];
      return dropped;
    },

    /** In `body`: each conflicted call's result rewritten to the conflict's
     *  error, and each note added to its message. Returns how many were. */
    rewrite(body) {
      const messages = Array.isArray(body?.messages) ? body.messages : [];
      const due = notes.filter((n) => messages[n.index]?.role === "user" && fingerprint(messages[n.index].content) === n.fingerprint);
      let n = 0;
      for (const r of resultsIn(body)) {
        const text = conflicted.get(r.tool_use_id);
        if (text && (r.content !== text || r.is_error !== true)) {
          r.content = text;
          r.is_error = true;
          n += 1;
        }
      }
      for (const note of due) {
        const m = messages[note.index];
        m.content = [...(typeof m.content === "string" ? [{ type: "text", text: m.content }] : m.content), { type: "text", text: note.text }];
        n += 1;
      }
      return n;
    },
  };
}

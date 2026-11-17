// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Claude Code's own Bash in the session VM (GAS_NATIVE_FILE_TOOLS=staged).
// The harness may never start a process (#100's guest profile refuses it),
// so a native Bash call is never released to it. The hold
// (inference_plane/native_hold.js) checks the call against the table below,
// then GAS runs it down the run tool's own path, as the tool user under the
// turn's lease, with a receipt bound to the call's tool_use_id and exact
// command. Claude Code gets the call rewritten to the gateway's native_bash
// tool, which hands back that result, once, for that id and that command,
// and runs nothing. After the receipt and the start, a cancel in Claude Code
// only cancels the result's delivery; it does not revoke the run.

import { createHash } from "node:crypto";

/** The longest a native Bash call may ask to run: the run tool's own. */
export const BASH_TIMEOUT_CAP_MS = 120_000;

/** What the model reads when a Bash call came after another call in its
 *  response, so running it at the hold would run it out of order. The same
 *  text every time: the model makes the call again unchanged (Phase 0,
 *  batch E). */
export const BASH_SPLIT_TEXT =
  "This Bash call was not run: Bash runs only when it is the next call in the response, and another call came before it. Make this exact Bash call again, unchanged, in your next response.";

/** What the model reads when Bash came before the file edits it follows were kept. */
export const BASH_NOT_READY_TEXT =
  "This Bash call was not run: file edits from an earlier response are not committed yet. Make this exact Bash call again, unchanged, in your next response.";

const ARGUMENTS = new Set(["command", "description", "timeout", "run_in_background"]);

/** `sha256:<hex>` of a command, exactly as the model wrote it. */
export const commandDigest = (command) => `sha256:${createHash("sha256").update(String(command), "utf8").digest("hex")}`;

/**
 * The table every native Bash call is checked against before anything is
 * judged or run: `{ ok: true, command, timeoutMs }`, or `{ ok: false,
 * reason }` with a reason the model reads. A file operation is the file
 * tools' (Read, Edit, Write); this checks no command's text.
 */
export function checkBashInput(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) return { ok: false, reason: "its input is not an object." };
  const unknown = Object.keys(input).filter((k) => !ARGUMENTS.has(k));
  if (unknown.length) return { ok: false, reason: `GAS does not run Bash with ${unknown.map((k) => `"${k}"`).join(", ")}. Make the call with only command, and optionally description and timeout.` };
  const { command, description, timeout, run_in_background: background } = input;
  if (typeof command !== "string" || !command.trim()) return { ok: false, reason: "command must be a non-empty string." };
  if (description !== undefined && typeof description !== "string") return { ok: false, reason: "description must be a string." };
  if (background !== undefined && background !== false) {
    return { ok: false, reason: "run_in_background is not available: each command runs in a sandbox that ends with the call. Run it in the foreground." };
  }
  if (timeout !== undefined && !(Number.isInteger(timeout) && timeout > 0 && timeout <= BASH_TIMEOUT_CAP_MS)) {
    return { ok: false, reason: `timeout must be a whole number of milliseconds from 1 to ${BASH_TIMEOUT_CAP_MS}: GAS runs a command for at most ${BASH_TIMEOUT_CAP_MS / 1000} s.` };
  }
  return { ok: true, command, timeoutMs: timeout ?? null };
}

/** What Claude Code's display shows for a native Bash GAS ran: the command
 *  as GAS ran it. */
export const displayInput = (input) => ({ command: input.command, ...(typeof input.description === "string" ? { description: input.description } : {}) });

/**
 * The results of native Bash calls GAS ran, each handed back once, to the
 * call with its tool_use_id and exactly its command.
 */
export function createNativeBashResults() {
  /** By tool_use_id: { command, text, isError, taken }. */
  const results = new Map();
  return {
    /** The run's outcome (handleRun's), for the call `id` with `command`. */
    settle(id, command, out) {
      const failed = out?.ran !== true || out?.result?.code !== 0;
      results.set(id, { command, text: out?.mcpText ?? "", isError: failed, taken: false });
    },
    has: (id) => results.has(id),
    /** The result for `id`, or why there is none. Never runs anything. */
    take(id, command) {
      const r = typeof id === "string" ? results.get(id) : null;
      if (!r) return { ok: false, text: "native_bash answers only a Bash call GAS ran for this session, and this is not one." };
      if (command !== r.command) return { ok: false, text: "native_bash answers only with the command GAS ran for this call, and this is another." };
      if (r.taken) return { ok: false, text: "The result of this Bash call was already returned." };
      r.taken = true;
      return { ok: true, text: r.text, isError: r.isError };
    },
  };
}

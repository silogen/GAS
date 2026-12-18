// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Claude Code's own file tools in the session VM (GAS_NATIVE_FILE_TOOLS=
// staged): the verdict on each native call the inference plane holds
// (inference_plane/native_hold.js). The harness works in its view of the
// project at /work/project, so a call names a file there; it is judged by
// the path relative to the project, as the gateway's own file tool would be.

import { posix } from "node:path";

import { NATIVE_FILE_TOOLS, NATIVE_FILE_WRITES } from "../../shared/ingress.js";
import { isRefusedFile, isRefusedPath } from "../../shared/refused_paths.js";

/** GUEST_PROJECT_PATH in sandbox-protocol: where the harness sees its view. */
export const GUEST_PROJECT_PATH = "/work/project";

/** GUEST_HARNESS_HOME in sandbox-protocol: the harness's home in the session VM. */
export const GUEST_HARNESS_HOME = "/home/harness";

/** The call's file relative to the project, or why it is not one. */
export function projectRelative(filePath, projectPath = GUEST_PROJECT_PATH) {
  if (typeof filePath !== "string" || !filePath.startsWith("/")) return { reason: `file_path must be an absolute path under ${projectPath}` };
  const rel = posix.relative(projectPath, posix.normalize(filePath));
  if (!rel || rel.startsWith("..") || posix.isAbsolute(rel)) return { reason: `${filePath} is not a file under ${projectPath}, the project` };
  return { rel };
}

/**
 * The verdict on one native call: `{ allow: true }`, or `{ allow: false,
 * reason }` with a reason the model reads. In order: the path must be in
 * the project; a write must not name a path GAS never syncs, and the turn's
 * lease must not be ReadOnly; then the policy engines judge it as the file
 * tool it stands for (`admit`, which resolves to judgeCall's inputs). A
 * decision that needs an approver is a refusal until the held-turn path
 * lands.
 * @param {{ id: string, name: string, input: object }} call
 * `held` is the turn's hold as the model is told it (run_handler.js
 * describeHold), said when a write is refused for the ReadOnly lease it holds.
 * @param {{ envelope: string|null, admit: (ask: { id: string, tool: string, input: object }) => Promise<object>, projectPath?: string, held?: string|null }} context
 */
export async function judgeNativeCall(call, { envelope, admit, projectPath = GUEST_PROJECT_PATH, held = null }) {
  const v = await verdict(call, { envelope, admit, projectPath, held });
  return v.allow ? v : { ...v, reason: `GAS refused this ${call.name}: ${v.reason}` };
}

/**
 * The verdict on a rewind Claude Code made to `path` (relative to the
 * project): back to `content` (null: the file gone, judged as a Write of
 * nothing to it). Only a write-capable lease may take a rewind, since its
 * approval is not wired yet; a state from an earlier lease is judged again
 * as a Write of that content under this one, so content rules see it; a
 * state this lease already held is not.
 * @param {{ id: string, path: string, content: string|null, current: boolean }} rewind
 * @param {{ envelope: string|null, admit: Function, projectPath?: string }} context
 */
export async function judgeRewind({ id, path, content, current }, { envelope, admit, projectPath = GUEST_PROJECT_PATH }) {
  if ((envelope ?? "ReadOnly") === "ReadOnly") return { allow: false, reason: "this turn's lease is ReadOnly, so it may not change files." };
  if (current) return { allow: true };
  const v = await verdict({ id, name: "Write", input: { file_path: `${projectPath}/${path}`, content: content ?? "" } }, { envelope, admit, projectPath });
  return v.allow ? { allow: true } : { allow: false, reason: v.reason };
}

async function verdict(call, { envelope, admit, projectPath, held = null }) {
  if (!NATIVE_FILE_TOOLS.includes(call.name)) return { allow: false, reason: "it is not one of the file tools GAS lets run natively." };
  const where = projectRelative(call.input?.file_path, projectPath);
  const path = where.rel ? { path: where.rel } : {};
  const refuse = (why) => ({ allow: false, reason: why, ...path });
  if (where.reason) return refuse(`${where.reason}.`);
  const write = NATIVE_FILE_WRITES.includes(call.name);
  if (write && (isRefusedPath(where.rel) || isRefusedFile(where.rel))) {
    return refuse(`${call.input.file_path} is a path GAS never syncs (git internals, direnv, editor and agent configs, virtual environments, Python bytecode), so the change would never reach the project. Leave that file alone.`);
  }
  if (write && (envelope ?? "ReadOnly") === "ReadOnly") {
    return refuse(held ? `this turn's lease is ReadOnly: ${held}.` : "this turn's lease is ReadOnly, so it may not change files. Say what you would change instead.");
  }
  const judged = await admit({ id: call.id, tool: call.name, input: { ...call.input, file_path: where.rel } });
  const because = judged?.admissionEngine?.reason ? ` (${judged.admissionEngine.reason})` : "";
  if (judged?.guardUnavailable) return refuse(`the policy check is unavailable${because}, so nothing is admitted. Try again later.`);
  if (judged?.policyWouldDeny) return refuse(`the policy does not allow it${because}.`);
  if (judged?.requireApproval) {
    return refuse(`it needs an approver's decision${because}, and Claude Code's own file tools cannot wait for one, so nothing was changed. Tell the user; do not try it another way.`);
  }
  return { allow: true, ...path };
}

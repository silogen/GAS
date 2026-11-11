// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The admission engine both gateway servers (unified_server.js and the
// standalone server.js) ask about each `run` call, and the unified gateway
// about each file tool call (file_tools.js), before the broker commits it.
// It is the one gate that reads what a command does: the AMD rules
// (shared/admission/amd_rules.js) and DefenseClaw (shared/admission/
// defenseclaw.js), whichever GAS_POLICY_ENGINES names; both by default, the
// strictest verdict deciding (shared/admission/combined.js).

import { resolve } from "node:path";

import { admissionFromEnv } from "../../shared/admission/factory.js";
import { buildAdmissionCall, judgeCall } from "../../shared/admission/contract.js";
import { ensureLeaseWorkspace } from "../../shared/state_namespace.js";
import { redactCommand } from "./axis.js";

/** The directory the command runs in, as handleRun picks it (the lease's
 *  workspace, else the gateway's own), absolute and existing: DefenseClaw
 *  resolves relative paths against it, and refuses an apply_patch whose files
 *  it cannot place. */
export function admissionCwd(stateRoot, identity) {
  const lease = identity?.lineage?.lease_id;
  return resolve((stateRoot && lease && ensureLeaseWorkspace(stateRoot, lease)) || process.cwd());
}

/**
 * The configured engine. Throws on a setting that cannot be used, so a bad
 * setting stops the server at startup rather than surprising a call.
 * @returns {{ label: string, name: string, judge: (call: { command: string, tool?: string, input?: object|null,
 *   argvRedacted?: string[]|null, identity: object, trace: object|null, cwd?: string|null,
 *   toolUseId?: string|null }) => Promise<object> }}
 *   name is the policy authority; judge resolves to handleRun's admission
 *   inputs: {} without an engine. A file tool call names the Claude Code tool
 *   it stands for (tool) and its arguments (input); command is then its shell form.
 */
export function connectorAdmission(env = process.env) {
  const { name, engine, mode } = admissionFromEnv(env);
  return {
    label: engine ? `${name}/${mode}` : "none",
    name,
    judge: async ({ command, tool = "run", input = null, argvRedacted = null, identity, trace, cwd = null, toolUseId = null }) => {
      if (!engine) return {};
      return judgeCall(
        engine,
        mode,
        buildAdmissionCall({
          tool,
          input,
          command,
          argvRedacted: argvRedacted ?? ["bash", "-c", redactCommand(command)],
          cwd,
          identity: identity.identityBlock(),
          trace,
          toolUseId,
          lineage: identity.lineage?.lease_id
            ? {
                campaign_id: identity.lineage.campaign_id ?? null,
                lease_id: identity.lineage.lease_id,
                parent_session: identity.parentSessionId?.() ?? null,
              }
            : null,
        }),
      );
    },
  };
}

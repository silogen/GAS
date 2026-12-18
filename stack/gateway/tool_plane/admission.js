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

import { homedir } from "node:os";
import { resolve } from "node:path";

import { admissionFromEnv } from "../../shared/admission/factory.js";
import { admissionPlanInputs, buildAdmissionCall, engineBlock, judgeCall } from "../../shared/admission/contract.js";
import { homeOfAccount } from "../../shared/identity_utils.js";
import { ensureLeaseWorkspace } from "../../shared/state_namespace.js";
import { loadDeskUsers } from "../session_door.js";
import { redactCommand } from "./axis.js";
import { GUEST_HARNESS_HOME } from "./native_files.js";

/**
 * The homes an agent's paths can be under, which the AMD rules read a ~ path
 * in the AXIS policy's deny list (~/.ssh) as: the gateway's own, the
 * harness's in the session VM, and each desk user's (AXIS_USER and
 * GATEWAY_DESK_USERS_FILE), where a harness on the host runs. Read once, at
 * startup; a desk user the user database does not know adds none.
 */
export function agentHomes(env = process.env, { ownHome = homedir(), lookupHome = homeOfAccount } = {}) {
  const file = String(env.GATEWAY_DESK_USERS_FILE || "").trim();
  const names = [String(env.AXIS_USER || "").trim(), ...((file && loadDeskUsers(file).names) || [])].filter(Boolean);
  const homes = [ownHome, GUEST_HARNESS_HOME, ...names.map((name) => lookupHome(name))];
  return [...new Set(homes.filter((h) => typeof h === "string" && h))];
}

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
 *   also lists further calls ({ tool, input, command, argvRedacted }) the call
 *   is admitted only with: a read's other names for its file.
 */
export function connectorAdmission(env = process.env) {
  const { name, engine, mode } = admissionFromEnv(env, { home: agentHomes(env) });
  return {
    label: engine ? `${name}/${mode}` : "none",
    name,
    judge: async ({ command, tool = "run", input = null, argvRedacted = null, identity, trace, cwd = null, toolUseId = null, also = [] }) => {
      if (!engine) return {};
      const asked = (c, id) =>
        buildAdmissionCall({
          tool: c.tool,
          input: c.input,
          command: c.command,
          argvRedacted: c.argvRedacted ?? ["bash", "-c", redactCommand(c.command)],
          cwd,
          identity: identity.identityBlock(),
          trace,
          toolUseId: id,
          lineage: identity.lineage?.lease_id
            ? {
                campaign_id: identity.lineage.campaign_id ?? null,
                lease_id: identity.lineage.lease_id,
                parent_session: identity.parentSessionId?.() ?? null,
              }
            : null,
        });
      const call = asked({ tool, input, command, argvRedacted }, toolUseId);
      if (!also.length) return judgeCall(engine, mode, call);
      // A read of a file with other names: each name is asked about as a read
      // of its own, and the strictest verdict decides, as combined.js decides
      // between engines.
      const verdicts = await Promise.all([call, ...also.map((c) => asked(c, null))].map((c) => engine.evaluate(c)));
      const verdict = strictest(verdicts);
      return { ...admissionPlanInputs(verdict, { mode }), admissionEngine: engineBlock(verdict, { mode }) };
    },
  };
}

/** The verdict that decides between several: a refusal, else one that could
 *  not judge, else a hold, else the first. */
export function strictest(verdicts) {
  return (
    verdicts.find((v) => v.reachable && v.decision === "refuse") ??
    verdicts.find((v) => !v.reachable) ??
    verdicts.find((v) => v.reachable && v.decision === "require_approval") ??
    verdicts[0]
  );
}

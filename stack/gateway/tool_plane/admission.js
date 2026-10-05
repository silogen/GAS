// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The admission engine both gateway servers (unified_server.js and the
// standalone server.js) ask about each `run` call before the broker commits it.
// It is the one gate that reads what a command does; why it is a gate of its
// own: shared/admission/amd_rules.js. Off unless ADMISSION_ENGINE=amd.

import { admissionFromEnv } from "../../shared/admission/factory.js";
import { buildAdmissionCall, judgeCall } from "../../shared/admission/contract.js";
import { redactCommand } from "./axis.js";

/**
 * The configured engine. Throws on a setting that cannot be used, so a bad
 * setting stops the server at startup rather than surprising a call.
 * @returns {{ label: string, judge: (call: { command: string, identity: object, trace: object|null }) => Promise<object> }}
 *   judge resolves to handleRun's admission inputs: {} without an engine.
 */
export function connectorAdmission(env = process.env) {
  const { engine, mode } = admissionFromEnv(env);
  return {
    label: engine ? `amd/${mode}` : "none",
    judge: async ({ command, identity, trace }) => {
      if (!engine) return {};
      return judgeCall(
        engine,
        mode,
        buildAdmissionCall({
          command,
          argvRedacted: ["bash", "-c", redactCommand(command)],
          identity: identity.identityBlock(),
          trace,
        }),
      );
    },
  };
}

// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The connector's admission engine, from ADMISSION_ENGINE, ADMISSION_MODE and
// ADMISSION_RULES, at startup. A setting that cannot be used stops the
// connector, rather than turning into a per-call surprise.

import { fileURLToPath } from "node:url";
import { AmdRulesAdmission } from "./amd_rules.js";

export const ADMISSION_ENGINES = Object.freeze(["none", "amd"]);
export const DEFAULT_RULES = fileURLToPath(new URL("../../platforms/halo/admission-rules.yaml", import.meta.url));

/** True if an AXIS_POLICY value names a file rather than a built-in policy. */
const looksLikePath = (v) => v.includes("/") || /\.ya?ml$/i.test(v);

/**
 * @returns {{ engine: object|null, mode: "observe"|"enforce" }} engine is null
 *   for ADMISSION_ENGINE=none
 * @throws {Error} naming every setting that cannot be used
 */
export function admissionFromEnv(env = process.env, opts = {}) {
  const name = (env.ADMISSION_ENGINE || "none").trim();
  const mode = (env.ADMISSION_MODE || "observe").trim();
  const rulesPath = env.ADMISSION_RULES || DEFAULT_RULES;
  const problems = [];
  if (!ADMISSION_ENGINES.includes(name)) {
    problems.push(
      `ADMISSION_ENGINE=${name} is not one of ${ADMISSION_ENGINES.join(", ")}. ` +
        `DefenseClaw is not a connector engine: it runs only behind the optional Claude Code hook.`,
    );
  }
  if (!["observe", "enforce"].includes(mode)) problems.push(`ADMISSION_MODE=${mode} must be observe or enforce`);
  if (problems.length) throw new Error(`invalid admission configuration:\n  - ${problems.join("\n  - ")}`);
  if (name === "none") return { engine: null, mode };

  const axisPolicy = env.AXIS_POLICY || "";
  try {
    const engine = AmdRulesAdmission.fromFiles({
      rulesPath,
      axisPolicyPath: looksLikePath(axisPolicy) ? axisPolicy : null,
      mode,
      ...opts,
    });
    return { engine, mode };
  } catch (e) {
    throw new Error(`ADMISSION_ENGINE=amd could not load ${rulesPath}: ${e.message || e}`);
  }
}

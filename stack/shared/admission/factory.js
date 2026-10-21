// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The connector's admission engine, from ADMISSION_ENGINE, ADMISSION_MODE
// (default enforce: the engine's verdict decides; observe only records it) and
// the engine's own settings, at startup. A setting that cannot be used stops
// the connector, rather than turning into a per-call surprise. The default is
// DefenseClaw, so a machine without it does not start until it is set up or
// another engine is named.
//
//   defenseclaw  (default) DEFENSECLAW_URL, DEFENSECLAW_TOKEN_FILE (required),
//                DEFENSECLAW_TIMEOUT_MS, DEFENSECLAW_VERSION, DEFENSECLAW_ROUTE
//   amd          ADMISSION_RULES (default platforms/halo/admission-rules.yaml)
//   none         no engine

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { AmdRulesAdmission } from "./amd_rules.js";
import { DefenseClawAdmission, ROUTES } from "./defenseclaw.js";

export const ADMISSION_ENGINES = Object.freeze(["none", "amd", "defenseclaw"]);
export const DEFAULT_ENGINE = "defenseclaw";
export const DEFAULT_RULES = fileURLToPath(new URL("../../platforms/halo/admission-rules.yaml", import.meta.url));

/** True if an AXIS_POLICY value names a file rather than a built-in policy. */
const looksLikePath = (v) => v.includes("/") || /\.ya?ml$/i.test(v);

/**
 * @returns {{ name: string, engine: object|null, mode: "observe"|"enforce" }}
 *   engine is null only for an explicit ADMISSION_ENGINE=none
 * @throws {Error} naming every setting that cannot be used
 */
export function admissionFromEnv(env = process.env, opts = {}) {
  const name = (env.ADMISSION_ENGINE || DEFAULT_ENGINE).trim();
  const mode = (env.ADMISSION_MODE || "enforce").trim();
  const problems = [];
  if (!ADMISSION_ENGINES.includes(name)) {
    problems.push(`ADMISSION_ENGINE=${name} is not one of ${ADMISSION_ENGINES.join(", ")}`);
  }
  if (!["observe", "enforce"].includes(mode)) problems.push(`ADMISSION_MODE=${mode} must be observe or enforce`);
  if (problems.length) throw new Error(`invalid admission configuration:\n  - ${problems.join("\n  - ")}`);
  if (name === "none") return { name, engine: null, mode };
  if (name === "defenseclaw") {
    try {
      return { name, engine: defenseClawFromEnv(env, mode, opts), mode };
    } catch (e) {
      if (env.ADMISSION_ENGINE) throw e;
      throw new Error(
        `${e.message}\nADMISSION_ENGINE defaults to defenseclaw: start it with platforms/halo/start_defenseclaw.sh, ` +
          "or name another engine (ADMISSION_ENGINE=amd or none)",
      );
    }
  }

  const rulesPath = env.ADMISSION_RULES || DEFAULT_RULES;
  const axisPolicy = env.AXIS_POLICY || "";
  try {
    const engine = AmdRulesAdmission.fromFiles({
      rulesPath,
      axisPolicyPath: looksLikePath(axisPolicy) ? axisPolicy : null,
      mode,
      ...opts,
    });
    return { name, engine, mode };
  } catch (e) {
    throw new Error(`ADMISSION_ENGINE=amd could not load ${rulesPath}: ${e.message || e}`);
  }
}

function defenseClawFromEnv(env, mode, opts) {
  const problems = [];
  const url = (env.DEFENSECLAW_URL || "http://127.0.0.1:18970").trim();
  if (!/^https?:\/\/[^/]+/.test(url)) problems.push(`DEFENSECLAW_URL=${url} is not an http(s) URL`);
  const route = (env.DEFENSECLAW_ROUTE || "claudecode-hook").trim();
  if (!ROUTES.includes(route)) problems.push(`DEFENSECLAW_ROUTE=${route} is not one of ${ROUTES.join(", ")}`);
  const timeoutMs = Number(env.DEFENSECLAW_TIMEOUT_MS || 2000);
  if (!Number.isInteger(timeoutMs) || timeoutMs <= 0) {
    problems.push(`DEFENSECLAW_TIMEOUT_MS=${env.DEFENSECLAW_TIMEOUT_MS} must be a positive integer`);
  }
  let token = "";
  const tokenFile = env.DEFENSECLAW_TOKEN_FILE || "";
  if (!tokenFile) {
    problems.push("ADMISSION_ENGINE=defenseclaw needs DEFENSECLAW_TOKEN_FILE, the gateway token's file");
  } else {
    try {
      token = readFileSync(tokenFile, "utf8").trim();
      if (!token) problems.push(`DEFENSECLAW_TOKEN_FILE=${tokenFile} is empty`);
    } catch (e) {
      problems.push(`DEFENSECLAW_TOKEN_FILE=${tokenFile} cannot be read: ${e.code || e.message}`);
    }
  }
  if (problems.length) throw new Error(`invalid admission configuration:\n  - ${problems.join("\n  - ")}`);
  return new DefenseClawAdmission({
    url,
    token,
    mode,
    route,
    timeoutMs,
    version: env.DEFENSECLAW_VERSION || null,
    clientName: "deskside-connector",
    ...opts,
  });
}

// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The connector's policy authority, from GAS_POLICY_AUTHORITY and that
// authority's own settings, at startup. Exactly one authority judges every
// call and its verdict is enforced; the other is not loaded, not asked and not
// recorded. A setting that cannot be used stops the connector, rather than
// turning into a per-call surprise. The default is DefenseClaw, so a machine
// without it does not start until it is set up or another authority is named.
//
//   defenseclaw  (default) Cisco DefenseClaw decides. DEFENSECLAW_URL,
//                DEFENSECLAW_TOKEN_FILE (required), DEFENSECLAW_TIMEOUT_MS,
//                DEFENSECLAW_VERSION, DEFENSECLAW_ROUTE (claudecode-hook,
//                inspect or agent-gateway). DEFENSECLAW_HOOK_SOCKET sends to a
//                managed DefenseClaw's hook socket instead, where the kernel
//                names the caller: agent-gateway only, and no token
//   amd          the AMD rules decide, in process. ADMISSION_RULES (default
//                platforms/halo/admission-rules.yaml)
//   none         no policy check: only the lease and AXIS stop a call. For
//                tests that exercise the planes without a policy.
//
// ADMISSION_ENGINE and ADMISSION_MODE, which this replaced, stop the connector
// when set, so an old configuration cannot silently change meaning.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { AmdRulesAdmission } from "./amd_rules.js";
import { DefenseClawAdmission, ROUTES, tokenInTheClear } from "./defenseclaw.js";

export const POLICY_AUTHORITIES = Object.freeze(["defenseclaw", "amd", "none"]);
export const DEFAULT_AUTHORITY = "defenseclaw";
const REPLACED = Object.freeze(["ADMISSION_ENGINE", "ADMISSION_MODE"]);
export const DEFAULT_RULES = fileURLToPath(new URL("../../platforms/halo/admission-rules.yaml", import.meta.url));

/** True if an AXIS_POLICY value names a file rather than a built-in policy. */
const looksLikePath = (v) => v.includes("/") || /\.ya?ml$/i.test(v);

/**
 * @returns {{ name: string, engine: object|null, mode: "enforce" }}
 *   name is the authority; engine is null only for GAS_POLICY_AUTHORITY=none
 * @throws {Error} naming every setting that cannot be used
 */
export function admissionFromEnv(env = process.env, opts = {}) {
  const name = (env.GAS_POLICY_AUTHORITY || DEFAULT_AUTHORITY).trim();
  const mode = "enforce";
  const problems = REPLACED.filter((k) => env[k] !== undefined).map(
    (k) => `${k} is no longer read: GAS_POLICY_AUTHORITY (${POLICY_AUTHORITIES.join(", ")}) names the authority, and its verdict is always enforced`,
  );
  if (!POLICY_AUTHORITIES.includes(name)) {
    problems.push(`GAS_POLICY_AUTHORITY=${name} is not one of ${POLICY_AUTHORITIES.join(", ")}`);
  }
  if (problems.length) throw new Error(`invalid admission configuration:\n  - ${problems.join("\n  - ")}`);
  if (name === "none") return { name, engine: null, mode };
  if (name === "defenseclaw") {
    try {
      return { name, engine: defenseClawFromEnv(env, mode, opts), mode };
    } catch (e) {
      if (env.GAS_POLICY_AUTHORITY) throw e;
      throw new Error(
        `${e.message}\nGAS_POLICY_AUTHORITY defaults to defenseclaw: start it with platforms/halo/start_defenseclaw.sh, ` +
          "or name the AMD rules (GAS_POLICY_AUTHORITY=amd)",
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
    throw new Error(`GAS_POLICY_AUTHORITY=amd could not load ${rulesPath}: ${e.message || e}`);
  }
}

function defenseClawFromEnv(env, mode, opts) {
  const problems = [];
  const socketPath = String(env.DEFENSECLAW_HOOK_SOCKET || "").trim() || null;
  const url = (env.DEFENSECLAW_URL || "http://127.0.0.1:18970").trim();
  const route = (env.DEFENSECLAW_ROUTE || "claudecode-hook").trim();
  if (!ROUTES.includes(route)) problems.push(`DEFENSECLAW_ROUTE=${route} is not one of ${ROUTES.join(", ")}`);
  const timeoutMs = Number(env.DEFENSECLAW_TIMEOUT_MS || 2000);
  if (!Number.isInteger(timeoutMs) || timeoutMs <= 0) {
    problems.push(`DEFENSECLAW_TIMEOUT_MS=${env.DEFENSECLAW_TIMEOUT_MS} must be a positive integer`);
  }
  let token = "";
  if (socketPath) {
    // The hook socket names its caller by kernel uid and serves a gateway only the agent-gateway route.
    if (route !== "agent-gateway") problems.push(`DEFENSECLAW_HOOK_SOCKET needs DEFENSECLAW_ROUTE=agent-gateway, not ${route}`);
  } else {
    if (!/^https?:\/\/[^/]+/.test(url)) problems.push(`DEFENSECLAW_URL=${url} is not an http(s) URL`);
    else if (tokenInTheClear(url)) {
      problems.push(`DEFENSECLAW_URL=${url} would send the gateway token in the clear: use https, or a loopback host`);
    }
    const tokenFile = env.DEFENSECLAW_TOKEN_FILE || "";
    if (!tokenFile) {
      problems.push("GAS_POLICY_AUTHORITY=defenseclaw needs DEFENSECLAW_TOKEN_FILE, the gateway token's file");
    } else {
      try {
        token = readFileSync(tokenFile, "utf8").trim();
        if (!token) problems.push(`DEFENSECLAW_TOKEN_FILE=${tokenFile} is empty`);
      } catch (e) {
        problems.push(`DEFENSECLAW_TOKEN_FILE=${tokenFile} cannot be read: ${e.code || e.message}`);
      }
    }
  }
  if (problems.length) throw new Error(`invalid admission configuration:\n  - ${problems.join("\n  - ")}`);
  return new DefenseClawAdmission({
    url,
    token,
    mode,
    route,
    socketPath,
    timeoutMs,
    version: env.DEFENSECLAW_VERSION || null,
    clientName: "deskside-connector",
    ...opts,
  });
}

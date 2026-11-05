// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The connector's policy check, from GAS_POLICY_ENGINES and each engine's own
// settings, at startup. Every engine it names judges every call and the
// strictest verdict is enforced (combined.js); an engine it does not name is
// not loaded, not asked and not recorded. A setting that cannot be used stops
// the connector, rather than turning into a per-call surprise. The default
// names both engines, so a machine without DefenseClaw does not start until it
// is set up or the AMD rules are named alone.
//
//   GAS_POLICY_ENGINES  a comma-separated list of
//     defenseclaw  Cisco DefenseClaw. DEFENSECLAW_URL, DEFENSECLAW_TOKEN_FILE
//                  (required), DEFENSECLAW_TIMEOUT_MS, DEFENSECLAW_VERSION,
//                  DEFENSECLAW_ROUTE (claudecode-hook, inspect or
//                  agent-gateway). DEFENSECLAW_HOOK_SOCKET sends to a managed
//                  DefenseClaw's hook socket instead, where the kernel names
//                  the caller: agent-gateway only, and no token
//     amd          the AMD rules, in process. ADMISSION_RULES (default
//                  platforms/halo/admission-rules.yaml), and AXIS_POLICY as a
//                  file, whose deny list the credential rule reads
//   or none, alone: no policy check, so only the lease and AXIS stop a call.
//   For tests that exercise the planes without a policy. Default
//   defenseclaw,amd. The engines are recorded in that order, however the
//   setting lists them.
//
// GAS_POLICY_AUTHORITY, which named a single engine, and ADMISSION_ENGINE and
// ADMISSION_MODE before it, stop the connector when set, so an old
// configuration cannot silently change meaning.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { AmdRulesAdmission } from "./amd_rules.js";
import { CombinedAdmission } from "./combined.js";
import { DefenseClawAdmission, ROUTES, tokenInTheClear } from "./defenseclaw.js";
import { sessionEnabled } from "../admit_consult.js";

export const POLICY_ENGINES = Object.freeze(["defenseclaw", "amd"]);
export const DEFAULT_ENGINES = Object.freeze(["defenseclaw", "amd"]);
const REPLACED = Object.freeze(["GAS_POLICY_AUTHORITY", "ADMISSION_ENGINE", "ADMISSION_MODE"]);
export const DEFAULT_RULES = fileURLToPath(new URL("../../platforms/halo/admission-rules.yaml", import.meta.url));

/** True if an AXIS_POLICY value names a file rather than a built-in policy. */
const looksLikePath = (v) => v.includes("/") || /\.ya?ml$/i.test(v);

/**
 * The engines GAS_POLICY_ENGINES names, in the order they are recorded, and
 * what is wrong with its value. `names` is empty for none.
 * @returns {{ names: string[], problems: string[] }}
 */
export function policyEngines(env = process.env) {
  const raw = String(env.GAS_POLICY_ENGINES ?? "").trim();
  if (!raw) return { names: [...DEFAULT_ENGINES], problems: [] };
  const listed = raw.split(",").map((n) => n.trim());
  if (listed.includes("none")) {
    return { names: [], problems: listed.length > 1 ? [`GAS_POLICY_ENGINES=${raw}: none cannot be listed with an engine`] : [] };
  }
  const problems = listed
    .filter((n) => !POLICY_ENGINES.includes(n))
    .map((n) => `GAS_POLICY_ENGINES=${raw}: ${n ? `${n} is` : "an empty entry is"} not one of ${POLICY_ENGINES.join(", ")}, none`);
  if (new Set(listed).size !== listed.length) problems.push(`GAS_POLICY_ENGINES=${raw} names an engine twice`);
  return { names: POLICY_ENGINES.filter((n) => listed.includes(n)), problems };
}

/**
 * @returns {{ name: string, engines: string[], engine: object|null, mode: "enforce" }}
 *   name is the engines joined with "," ("none" for none), engines the
 *   engines' names; engine is null only for GAS_POLICY_ENGINES=none
 * @throws {Error} naming every setting that cannot be used
 */
export function admissionFromEnv(env = process.env, opts = {}) {
  const mode = "enforce";
  const { names, problems } = policyEngines(env);
  problems.unshift(
    ...REPLACED.filter((k) => env[k] !== undefined).map(
      (k) =>
        `${k} is no longer read: GAS_POLICY_ENGINES (${POLICY_ENGINES.join(", ")}, both as ${DEFAULT_ENGINES.join(",")}, ` +
        "or none) names the engines that check each call, and every verdict is enforced",
    ),
  );
  if (problems.length) throw new Error(`invalid admission configuration:\n  - ${problems.join("\n  - ")}`);
  if (!names.length) return { name: "none", engines: [], engine: null, mode };

  const engines = [];
  const failures = [];
  for (const name of names) {
    try {
      engines.push(name === "defenseclaw" ? defenseClawFromEnv(env, mode, opts) : amdRulesFromEnv(env, mode, opts));
    } catch (e) {
      failures.push(e.message);
    }
  }
  if (failures.length) {
    throw new Error(
      failures.join("\n") +
        (String(env.GAS_POLICY_ENGINES ?? "").trim()
          ? ""
          : `\nGAS_POLICY_ENGINES defaults to ${DEFAULT_ENGINES.join(",")}: start DefenseClaw with ` +
            "platforms/halo/start_defenseclaw.sh, or name the AMD rules alone (GAS_POLICY_ENGINES=amd)"),
    );
  }
  const engine = engines.length === 1 ? engines[0] : new CombinedAdmission({ engines, mode });
  return { name: names.join(","), engines: names, engine, mode };
}

function amdRulesFromEnv(env, mode, opts) {
  const rulesPath = env.ADMISSION_RULES || DEFAULT_RULES;
  const axisPolicy = env.AXIS_POLICY || "";
  try {
    return AmdRulesAdmission.fromFiles({
      rulesPath,
      axisPolicyPath: looksLikePath(axisPolicy) ? axisPolicy : null,
      mode,
      ...opts,
    });
  } catch (e) {
    throw new Error(`GAS_POLICY_ENGINES names amd, whose rules could not load from ${rulesPath}: ${e.message || e}`);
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
      problems.push("GAS_POLICY_ENGINES names defenseclaw, which needs DEFENSECLAW_TOKEN_FILE, the gateway token's file");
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
    // DEFENSECLAW_SESSION=on: each call's check names its session in the header too.
    ...(sessionEnabled(env) ? { sessionHeader: true } : {}),
    ...opts,
  });
}

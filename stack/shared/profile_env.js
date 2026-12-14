// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// GAS_PROFILE: unset or "dev" is dev, "production" is production, and any
// other value refuses, so a near miss ("Production", "prod") never starts dev
// in production's place. No imports: the approver and the authority manifest
// read it without loading gas_profile.js.

export const PROFILES = Object.freeze(["dev", "production"]);

/** Do not coerce, trim or use ||: even an empty setting opts into the experiment. */
export function axisMode(env = process.env) {
  if (!Object.hasOwn(env, "GAS_EXPERIMENTAL_AXIS_MODE")) return "per_call";
  const mode = env.GAS_EXPERIMENTAL_AXIS_MODE;
  if (!["per_call", "per_lease", "none"].includes(mode)) {
    throw new Error("GAS_EXPERIMENTAL_AXIS_MODE must be per_call, per_lease or none");
  }
  if (String(env.GAS_PROFILE ?? "").trim() === "production" || String(env.GAS_LAYOUT ?? "").trim() !== "user") {
    throw new Error("GAS_EXPERIMENTAL_AXIS_MODE is for dev checkouts (GAS_LAYOUT=user) only");
  }
  return mode;
}

/** "dev" or "production"; throws on any other GAS_PROFILE. */
export function gasProfile(env = process.env) {
  const value = String(env?.GAS_PROFILE ?? "").trim();
  axisMode(env);
  if (value === "") return "dev";
  if (PROFILES.includes(value)) return value;
  throw new Error(`GAS_PROFILE=${JSON.stringify(value)} is not a profile: set production or dev, or leave it unset for dev`);
}

/** Validate before opening a helper connection. Effective modes must still
 *  be attested independently at create and at every execution. */
export function executionMode(env = process.env, platform = process.platform) {
  const mode = axisMode(env);
  if (mode === "per_call") return mode;
  const refuse = (why) => { throw new Error(`GAS_EXPERIMENTAL_AXIS_MODE=${mode} ${why}`); };
  if (gasProfile(env) !== "dev" || platform !== "linux" || env.SANDBOX_PROFILE !== "high_assurance"
      || !String(env.SANDBOX_SOCKET || "").trim() || !String(env.GAS_BROKER_SOCKET || "").trim()) {
    refuse("requires dev, high_assurance Firecracker, SANDBOX_SOCKET and GAS_BROKER_SOCKET");
  }
  if (!["", "on"].includes(String(env.GAS_LEASE_LIMITS ?? "").trim())) refuse("requires lease limits");
  if (String(env.GAS_MCP_LAUNCHER_SOCKET ?? "").trim()) refuse("cannot launch outside MCP servers under host AXIS");
  if (mode === "per_lease" && env.SANDBOX_SYNC === "each") refuse("cannot release before every export under SANDBOX_SYNC=each");
  for (const key of ["AXIS_WRAP_AGENT", "AXIS_WRAP_REQUIRED", "GAS_NATIVE_FILE_TOOLS", "GAS_SERVICE_PORTS"]) {
    if (!["", "0", "off", "false", "no"].includes(String(env[key] ?? "").trim())) refuse(`does not support ${key}`);
  }
  return mode;
}

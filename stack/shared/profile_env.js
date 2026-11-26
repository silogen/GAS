// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// GAS_PROFILE: unset or "dev" is dev, "production" is production, and any
// other value refuses, so a near miss ("Production", "prod") never starts dev
// in production's place. No imports: the approver and the authority manifest
// read it without loading gas_profile.js.

export const PROFILES = Object.freeze(["dev", "production"]);

/** "dev" or "production"; throws on any other GAS_PROFILE. */
export function gasProfile(env = process.env) {
  const value = String(env?.GAS_PROFILE ?? "").trim();
  if (value === "" || value === "dev") return "dev";
  if (value === "production") return "production";
  throw new Error(`GAS_PROFILE=${JSON.stringify(value)} is not a profile: set production or dev, or leave it unset for dev`);
}

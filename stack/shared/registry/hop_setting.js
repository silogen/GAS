// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// GAS_REGISTRY_HOP: on, off, or auto, the default. auto is on when the catalog
// the gateway pins (AXIS_CATALOG) has a row with registry egress: the row
// already says what may be installed, so the hop follows it. It is resolved
// once, before the gateway starts (gateway/run_unified.sh, and the installer
// for the default harness and gateway.env), so the gateway, the launcher and
// tool gating read the same on or off. On Windows auto is off: the hop is not
// ported there.

import { loadCatalogFile } from "../catalog.js";
import { catalogPathFromEnv } from "../gas_profile.js";

export const REGISTRY_HOP_VALUES = Object.freeze(["on", "off", "auto"]);

/** Whether any row of the catalog grants registry egress. */
export function catalogHasRegistry(catalog) {
  return (catalog?.rows ?? []).some((row) => (row.egress ?? []).some((e) => e?.audience === "registry"));
}

/**
 * The hop's setting as the gateway reads it, and why.
 * @returns {{ value: "on"|"off", reason: string }}
 */
export function resolveRegistryHop(env = process.env, { platform = process.platform, load = loadCatalogFile } = {}) {
  const asked = String(env.GAS_REGISTRY_HOP ?? "").trim() || "auto";
  if (!REGISTRY_HOP_VALUES.includes(asked)) {
    throw new Error(`GAS_REGISTRY_HOP is on, off or auto, not ${JSON.stringify(asked)}`);
  }
  if (asked !== "auto") return { value: asked, reason: "set" };
  if (platform === "win32") return { value: "off", reason: "windows" };
  const path = catalogPathFromEnv(env);
  let catalog;
  try {
    catalog = load(path);
  } catch (e) {
    return { value: "off", reason: `catalog_unreadable: ${e?.message || e}` };
  }
  return catalogHasRegistry(catalog)
    ? { value: "on", reason: "catalog_has_registry" }
    : { value: "off", reason: "catalog_has_no_registry" };
}

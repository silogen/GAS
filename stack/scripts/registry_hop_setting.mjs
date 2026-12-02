#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// registry_hop_setting.mjs: GAS_REGISTRY_HOP as the gateway will read it, on or
// off, from GAS_REGISTRY_HOP (on, off or auto, the default) and the catalog
// AXIS_CATALOG names (shared/registry/hop_setting.js). Prints the value, and
// why on stderr; exits 2 for a value that is none of the three.
// gateway/run_unified.sh and install_service_accounts.sh ask it.

import { resolveRegistryHop } from "../shared/registry/hop_setting.js";

try {
  const { value, reason } = resolveRegistryHop(process.env);
  console.error(`[registry-hop] ${value} (${reason})`);
  console.log(value);
} catch (e) {
  console.error(`[registry-hop] ${e.message}`);
  process.exit(2);
}

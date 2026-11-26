#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// production_env_check.mjs <env file>: what GAS_PROFILE=production would refuse
// in a gateway started with this systemd EnvironmentFile. Prints each reason on
// its own line and exits 1 when there is one, or when GAS_PROFILE is neither
// production nor dev. install_service_accounts.sh asks it before anything
// changes.

import { readFileSync } from "node:fs";

import { parseEnvFile } from "../shared/env_file.js";
import { productionGuard } from "../shared/gas_profile.js";

const [file] = process.argv.slice(2);
if (!file) {
  console.error("usage: production_env_check.mjs <env file>");
  process.exit(2);
}
const env = parseEnvFile(readFileSync(file, "utf8"));
let result;
try {
  result = productionGuard(env);
} catch (e) {
  result = { ok: false, reasons: [e.message] };
}
for (const r of result.reasons) console.log(r);
process.exit(result.ok ? 0 : 1);

#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// production_env_check.mjs <env file>: what GAS_PROFILE=production would refuse
// in a gateway started with this systemd EnvironmentFile. Prints each reason on
// its own line and exits 1 when there is one. install_service_accounts.sh asks
// it before anything changes.

import { readFileSync } from "node:fs";

import { parseEnvFile } from "../shared/env_file.js";
import { productionGuard, removedSettingsReasons } from "../shared/gas_profile.js";

const [file] = process.argv.slice(2);
if (!file) {
  console.error("usage: production_env_check.mjs <env file>");
  process.exit(2);
}
const env = parseEnvFile(readFileSync(file, "utf8"));
const reasons = [...removedSettingsReasons(env), ...productionGuard(env).reasons];
for (const r of reasons) console.log(r);
process.exit(reasons.length ? 1 : 0);

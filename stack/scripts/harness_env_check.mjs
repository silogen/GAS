#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// harness_env_check.mjs <env file> [--helper-developer-skills=on|off]:
// why a gateway started with this systemd EnvironmentFile would refuse to
// start its harness. The optional helper setting checks the planned helper
// config too. Prints each reason on its own line and exits 1 when there is one.
// install_service_accounts.sh asks it, whatever --profile, before anything
// changes.

import { readFileSync } from "node:fs";

import { harnessStartReasons, nativeFileToolsStartReasons } from "../gateway/tool_plane/session_sandbox.js";
import { parseEnvFile } from "../shared/env_file.js";
import { harnessLaunchFromEnv } from "../shared/harness_launch.js";

const [file, helperSkills, ...rest] = process.argv.slice(2);
if (!file || rest.length || (helperSkills !== undefined && !/^--helper-developer-skills=(on|off)$/.test(helperSkills))) {
  console.error("usage: harness_env_check.mjs <env file> [--helper-developer-skills=on|off]");
  process.exit(2);
}
const env = parseEnvFile(readFileSync(file, "utf8"));
const reasons = [...harnessStartReasons(env), ...nativeFileToolsStartReasons(env)];
if (helperSkills === "--helper-developer-skills=off" && harnessLaunchFromEnv(env)?.developer_skills?.state === "loaded") {
  reasons.push("the retained VM harness launch lists developer skills but the helper would have them off; " +
    "keep --env GAS_DEVELOPER_SKILLS=on or replace the launch with --harness-argv");
}
for (const r of reasons) console.log(r);
process.exit(reasons.length ? 1 : 0);

#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// harness_env_check.mjs <env file>: why a gateway started with this systemd
// EnvironmentFile would refuse to start its harness (harnessStartReasons and
// nativeFileToolsStartReasons, the gateway's own start-up checks). Prints each
// reason on its own line and exits 1 when there is one.
// install_service_accounts.sh asks it, whatever --profile, before anything
// changes.

import { readFileSync } from "node:fs";

import { harnessStartReasons, nativeFileToolsStartReasons } from "../gateway/tool_plane/session_sandbox.js";

const [file] = process.argv.slice(2);
if (!file) {
  console.error("usage: harness_env_check.mjs <env file>");
  process.exit(2);
}
const env = {};
for (const line of readFileSync(file, "utf8").split(/\r?\n/)) {
  const m = line.match(/^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/);
  if (m) env[m[1]] = m[2];
}
const reasons = [...harnessStartReasons(env), ...nativeFileToolsStartReasons(env)];
for (const r of reasons) console.log(r);
process.exit(reasons.length ? 1 : 0);

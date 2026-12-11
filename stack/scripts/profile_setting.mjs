// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Print the same profile the Node services use. With a file, read the
// installed gateway's settings, not the environment of the installer.
import { readFileSync } from "node:fs";
import { parseEnvFile } from "../shared/env_file.js";
import { gasProfile } from "../shared/profile_env.js";

function installedEnv(file) {
  const text = readFileSync(file, "utf8");
  // The installer writes single-line assignments. Decline unsupported
  // syntax so a line inside a continued value cannot decide the profile.
  for (const [index, line] of text.split(/\r?\n/).entries()) {
    if (/^[ \t]*(?:[#;].*)?$/.test(line)) continue;
    const assignment = line.match(/^[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*(.*)$/);
    const value = assignment?.[2];
    if (value === undefined || value.endsWith("\\")
        || (value.startsWith("'") && !/^'[^']*'[ \t]*$/.test(value))
        || (value.startsWith('"') && !/^"(?:[^"\\]|\\.)*"[ \t]*$/.test(value))
        || (assignment[1] === "GAS_PROFILE" && value.includes("\\"))) {
      throw new Error(`${file}:${index + 1}: cannot determine profile from this environment file syntax`);
    }
  }
  return parseEnvFile(text);
}

try {
  const [file] = process.argv.slice(2);
  const env = file === undefined ? process.env : installedEnv(file);
  console.log(gasProfile(env));
} catch (e) {
  console.error(`[profile] ${e.message}`);
  process.exitCode = 1;
}

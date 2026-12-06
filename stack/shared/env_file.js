// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

/** Single-line assignments from the installer's EnvironmentFile. Ignore
 *  whitespace around the key, let the last assignment win, and preserve
 *  the contents of a single-quoted value (e.g. HARNESS_ARGV's JSON) or a
 *  plain double-quoted value without escapes. */
export function parseEnvFile(text) {
  const env = {};
  for (const line of String(text).split(/\r?\n/)) {
    const m = line.match(/^[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*=(.*)$/);
    if (!m) continue;
    const quoted = m[2].match(/^[ \t]*'([^']*)'[ \t]*$/) ?? m[2].match(/^[ \t]*"([^"\\]*)"[ \t]*$/);
    env[m[1]] = quoted ? quoted[1] : m[2];
  }
  return env;
}

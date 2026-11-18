// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

/** KEY=VALUE lines as systemd reads an EnvironmentFile install_service_accounts.sh
 *  writes: a later line wins, and a value wholly in single quotes is taken as
 *  it stands without them (HARNESS_ARGV, whose JSON has double quotes, which
 *  systemd would read as quoting). */
export function parseEnvFile(text) {
  const env = {};
  for (const line of String(text).split(/\r?\n/)) {
    const m = line.match(/^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/);
    if (!m) continue;
    const quoted = m[2].match(/^'([^']*)'$/);
    env[m[1]] = quoted ? quoted[1] : m[2];
  }
  return env;
}

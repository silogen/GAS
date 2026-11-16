// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What a new Claude Code config directory starts with. A governed Claude Code
// gets a fresh CLAUDE_CONFIG_DIR (sealed per launch, or per conversation), so
// without this its first-run dialogs, the theme and the welcome, appear every
// time. Only those are seeded: answers that grant trust (an API key's use, a
// folder's trust) stay with the person at the terminal.

import { writeFileSync } from "node:fs";
import { join } from "node:path";

export const SEEDED_CONFIG = Object.freeze({ hasCompletedOnboarding: true, theme: "dark" });

/** Writes `<dir>/.claude.json` with SEEDED_CONFIG unless it exists. Returns
 *  whether it wrote. */
export function seedHarnessConfig(dir) {
  try {
    writeFileSync(join(dir, ".claude.json"), `${JSON.stringify(SEEDED_CONFIG, null, 2)}\n`, { flag: "wx", mode: 0o600 });
    return true;
  } catch (e) {
    if (e.code === "EEXIST") return false;
    throw e;
  }
}

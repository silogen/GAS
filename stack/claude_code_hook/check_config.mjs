#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Validates the hook configuration once, before Claude Code starts, so a
// mistake stops the run instead of silently losing every hook event.
// claude_job.sh runs it with CLAUDE_HOOK=log. Exits 2 listing every problem;
// warnings go to stderr and do not stop the run.

import { ConfigError, hookWarnings, loadHookConfig } from "./config.js";

try {
  for (const w of hookWarnings(loadHookConfig(process.env))) {
    process.stderr.write(`[claude-code-hook] ${w}\n`);
  }
} catch (e) {
  if (!(e instanceof ConfigError)) throw e;
  process.stderr.write(`[claude-code-hook] ${e.message}\n`);
  process.exit(2);
}

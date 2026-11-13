// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { SEEDED_CONFIG, seedHarnessConfig } from "./harness_config.js";

test("a new config directory gets the onboarding and the theme answered, and no trust", () => {
  const dir = mkdtempSync(join(tmpdir(), "harness-config-"));
  try {
    assert.equal(seedHarnessConfig(dir), true);
    const seeded = JSON.parse(readFileSync(join(dir, ".claude.json"), "utf8"));
    assert.deepEqual(seeded, { hasCompletedOnboarding: true, theme: "dark" });
    assert.equal(seeded.customApiKeyResponses, undefined);
    assert.equal(seeded.projects, undefined);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a config directory Claude Code already wrote is left as it is", () => {
  const dir = mkdtempSync(join(tmpdir(), "harness-config-"));
  try {
    writeFileSync(join(dir, ".claude.json"), '{"theme":"light","numStartups":4}\n');
    assert.equal(seedHarnessConfig(dir), false);
    assert.equal(readFileSync(join(dir, ".claude.json"), "utf8"), '{"theme":"light","numStartups":4}\n');
    assert.equal(SEEDED_CONFIG.theme, "dark");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

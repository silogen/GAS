// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// env.sh keeps the system python3 ahead of the toolchain's venvs, which a
// sandboxed command cannot reach, and smoke.sh does not pass when it tested
// nothing.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const HALO = fileURLToPath(new URL(".", import.meta.url));
const skip = process.platform === "win32" ? "a Linux desk" : false;

function scratch(t) {
  const dir = mkdtempSync(join(tmpdir(), "gas-env-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function stub(path) {
  mkdirSync(join(path, ".."), { recursive: true });
  writeFileSync(path, "#!/bin/sh\necho venv\n");
  chmodSync(path, 0o755);
}

test("env.sh, sourced once or twice, leaves python3 the system's and still finds the venvs' tools", { skip }, (t) => {
  const python = spawnSync("/bin/bash", ["-c", "PATH=/usr/bin:/bin command -v python3"], { encoding: "utf8" }).stdout.trim();
  if (!python) {
    t.skip("no system python3 here");
    return;
  }
  const dir = scratch(t);
  const tools = join(dir, "tools");
  for (const venv of ["hf-venv", "lemon-venv"]) stub(join(tools, venv, "bin", "python3"));
  stub(join(tools, "hf-venv", "bin", "hf"));
  stub(join(tools, "lemon-venv", "bin", "lemonade-server"));
  const env = { HOME: dir, NVM_DIR: join(dir, "no-nvm"), HALO_TOOLS: tools, PATH: "/usr/bin:/bin", TMPDIR: "" };
  for (const times of [1, 2]) {
    const r = spawnSync(
      "/bin/bash",
      ["-c", 'for _ in $(seq "$2"); do . "$1" >/dev/null 2>&1; done; command -v python3; command -v hf; command -v lemonade-server', "bash", join(HALO, "env.sh"), String(times)],
      { encoding: "utf8", env },
    );
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(r.stdout.trim().split("\n"), [python, join(tools, "hf-venv", "bin", "hf"), join(tools, "lemon-venv", "bin", "lemonade-server")], `sourced ${times}x`);
  }
});

function smoke(t, scenarios) {
  const dir = scratch(t);
  const env = { ...process.env, HOME: dir, NVM_DIR: join(dir, "no-nvm"), HALO_TOOLS: join(dir, "tools"), TMPDIR: "" };
  for (const k of Object.keys(env)) if (/^(FRONTIER_|GATEWAY_KEY$|ANTHROPIC_)/.test(k)) delete env[k];
  Object.assign(env, { GAS_POLICY_ENGINES: "amd", LEMON_UPSTREAM: "http://127.0.0.1:1", SCENARIOS: scenarios });
  return spawnSync("/bin/bash", [join(HALO, "smoke.sh")], { encoding: "utf8", env, timeout: 30000 });
}

test("smoke.sh exits 2, not 0, when every setting is skipped", { skip }, (t) => {
  const r = smoke(t, "frontier");
  assert.match(r.stdout, /frontier\s+SKIP/);
  assert.match(r.stdout, /nothing was tested/);
  assert.equal(r.status, 2, r.stdout + r.stderr);
});

test("smoke.sh still exits 1 when a setting fails", { skip }, (t) => {
  const r = smoke(t, "frontier no-such-setting");
  assert.doesNotMatch(r.stdout, /nothing was tested/);
  assert.equal(r.status, 1, r.stdout + r.stderr);
});

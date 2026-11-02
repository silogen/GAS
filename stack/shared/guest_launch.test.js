// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// tool_gating.env.sh's other launches: the product launch prep stops on what
// the host launch cannot honor, and the guest launch in the session VM
// (axis_guest_claude_argv, --bare) refuses what it does not honor yet,
// instead of starting without it.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const GATING = join(dirname(fileURLToPath(import.meta.url)), "..", "scripts", "tool_gating.env.sh");

// A bash that does not see this process's environment (WSL's, on Windows) cannot run these.
const bash = spawnSync("bash", ["-c", 'echo "$GAS_BASH_PROBE"'], { encoding: "utf8", env: { ...process.env, GAS_BASH_PROBE: "ok" } });
const haveBash = bash.status === 0 && bash.stdout.trim() === "ok";

function gating(script, env = {}) {
  return spawnSync("bash", ["-c", `source "$GATING"; ${script}`], {
    encoding: "utf8",
    env: { PATH: process.env.PATH, HOME: process.env.HOME ?? "", GATING: GATING.replace(/\\/g, "/"), ...env },
  });
}

test("axis_product_launch_prep stops on a GAS_HARNESS_TOOLS the host launch does not know", { skip: !haveBash && "no bash" }, () => {
  const bad = gating("axis_product_launch_prep; echo rc=$?", { HARNESS_IN_VM: "0", GAS_HARNESS_TOOLS: "Bash" });
  assert.match(bad.stdout, /rc=2/);
  assert.match(bad.stderr, /GAS_HARNESS_TOOLS must be/);
  const ok = gating("axis_product_launch_prep; echo rc=$?", { HARNESS_IN_VM: "0", GAS_HARNESS_TOOLS: "bookkeeping" });
  assert.match(ok.stdout, /rc=0/, ok.stderr);
});

test("the guest launch in the session VM refuses what it does not honor yet, and starts as before without it", { skip: !haveBash && "no bash" }, () => {
  for (const env of [
    { GAS_HARNESS_TOOLS: "bookkeeping" },
    { GAS_HARNESS_TOOLS: "planning" },
    { GAS_PROJECT_MEMORY: "on" },
    { GAS_PLANNING: "on" },
    { GAS_PLAN_FIRST: "on" },
  ]) {
    const r = gating('axis_guest_claude_argv "echo PONG"; echo rc=$?; echo "argv=${HARNESS_ARGV:-}"', env);
    assert.match(r.stdout, /rc=2/, JSON.stringify(env));
    assert.match(r.stdout, /^argv=$/m, "no HARNESS_ARGV");
    assert.match(r.stderr, /host launches for now/);
  }
  const plain = gating('axis_guest_claude_argv "echo PONG" && echo "$HARNESS_ARGV"');
  assert.equal(plain.status, 0, plain.stderr);
  assert.deepEqual(JSON.parse(plain.stdout.trim()).slice(0, 4), ["/harness/bin/claude", "-p", "echo PONG", "--bare"]);
});

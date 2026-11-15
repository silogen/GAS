// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The installed gas command (platforms/halo/gas.sh): what it refuses before it
// reaches a service, so these run without an install.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const GAS = fileURLToPath(new URL("../platforms/halo/gas.sh", import.meta.url));
const skip = process.platform === "win32" ? "the installed services are Linux" : false;

function gas(args, env = {}) {
  const r = spawnSync("bash", [GAS, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, ...env } });
  return { code: r.status, err: r.stderr };
}

test("gas: no command, or one it does not know, prints its usage", { skip }, () => {
  for (const args of [[], ["start"], ["status", "extra"], ["work", "extra"]]) {
    const r = gas(args);
    assert.equal(r.code, 2, args.join(" "));
    assert.match(r.err, /usage: gas claude \[--new-work \| --resume LEASE\] \| gas status \| gas work \| gas approve/, args.join(" "));
  }
});

test("gas work: refused, and says why, where GAS is not installed", { skip }, () => {
  const r = gas(["work"]);
  assert.equal(r.code, 2);
  assert.match(r.err, /no GAS in .*: install it with install_service_accounts\.sh/);
});

test("gas claude: only the door's own options, and only on a terminal", { skip }, () => {
  const bad = gas(["claude", "--interactive"]);
  assert.equal(bad.code, 2);
  assert.match(bad.err, /unknown option --interactive/);
  const piped = gas(["claude", "--resume", "lease-1"]);
  assert.equal(piped.code, 2);
  assert.match(piped.err, /needs a terminal/);
});

test("gas approve: refused, and says why, without an approver to ask", { skip }, () => {
  const dir = mkdtempSync(join(tmpdir(), "gas-command-"));
  try {
    const r = gas(["approve", "list"], { APPROVER_ADMIN_SOCKET: join(dir, "admin.sock") });
    assert.equal(r.code, 2);
    assert.match(r.err, /no approver at .*admin\.sock: the install has no --approver/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

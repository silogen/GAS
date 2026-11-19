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

test("gas claude: nothing, --new-work or --resume LEASE; a stray or missing argument is refused, not ignored", { skip }, () => {
  for (const [args, why] of [
    [["typo"], /gas claude: typo is not an option/],
    [[""], /gas claude:  is not an option/],
    [["--new-work", "typo"], /--new-work takes nothing after it \(typo\)/],
    [["--new-work", "--resume", "lease-1"], /--new-work takes nothing after it/],
    [["--resume"], /--resume needs a LEASE/],
    [["--resume", ""], /--resume needs a LEASE/],
    [["--resume", "--new-work"], /--resume needs a LEASE/],
    [["--resume", "lease-1", "typo"], /--resume takes one LEASE \(typo is extra\)/],
    [["--resume", "lease-1", "--new-work"], /--resume takes one LEASE/],
  ]) {
    const r = gas(["claude", ...args]);
    assert.equal(r.code, 2, JSON.stringify(args));
    assert.match(r.err, why, JSON.stringify(args));
    assert.doesNotMatch(r.err, /needs a terminal/, `${JSON.stringify(args)} is refused before anything else`);
  }
  for (const args of [[], ["--new-work"], ["--resume", "lease-1"]]) {
    assert.match(gas(["claude", ...args]).err, /needs a terminal/, `${JSON.stringify(args)} parses`);
  }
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

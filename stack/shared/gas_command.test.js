// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The installed gas command (platforms/halo/gas.sh): what it refuses before it
// reaches a service, so these run without an install.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import net from "node:net";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const GAS = fileURLToPath(new URL("../platforms/halo/gas.sh", import.meta.url));
const skip = process.platform === "win32" ? "the installed services are Linux" : false;

function gas(args, env = {}) {
  const r = spawnSync("bash", [GAS, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, ...env } });
  return { code: r.status, out: r.stdout, err: r.stderr };
}

test("gas help: every command in a sentence, on stdout, and nothing else after it", { skip }, () => {
  for (const args of [["help"], ["--help"], ["-h"]]) {
    const r = gas(args);
    assert.equal(r.code, 0, args.join(" "));
    for (const cmd of ["gas claude", "gas claude --project DIR", "gas claude --resume LEASE", "gas status", "gas ask", "gas ask watch", "gas log", "gas approve"]) {
      assert.match(r.out, new RegExp(`^  ${cmd}( |$)`, "m"), `${args.join(" ")} lists ${cmd}`);
    }
  }
  assert.match(gas(["help"]).out, /\(Ctrl-Space detaches;/, "the key the door's client detaches on by default");
  const extra = gas(["help", "claude"]);
  assert.equal(extra.code, 2);
  assert.match(extra.err, /usage: gas claude/);
});

test("gas log: refused, and says why, where GAS is not installed", { skip }, () => {
  const r = gas(["log"]);
  assert.equal(r.code, 2);
  assert.match(r.err, /no GAS in .*: install it with install_service_accounts\.sh/);
});

const notRoot = skip || (process.getuid?.() === 0 ? "root can read any file" : false);
test("gas log: a snapshot that is there but cannot be read is not called missing", { skip: notRoot }, () => {
  const dir = mkdtempSync(join(tmpdir(), "gas-command-"));
  try {
    // An install as gas.sh finds one, for a member of gas-audit.
    for (const d of ["bin", "stack", "path"]) mkdirSync(join(dir, d));
    copyFileSync(GAS, join(dir, "bin", "gas"));
    symlinkSync(process.execPath, join(dir, "bin", "node"));
    writeFileSync(join(dir, "path", "id"), '#!/bin/sh\n[ "$1" = -nG ] && echo gas-audit || echo dev\n', { mode: 0o755 });
    const snapshot = join(dir, "audit.db");
    const run = () =>
      spawnSync("bash", [join(dir, "bin", "gas"), "log"], {
        encoding: "utf8",
        env: { ...process.env, PATH: `${join(dir, "path")}:${process.env.PATH}`, GAS_AUDIT_SNAPSHOT: snapshot },
      });
    const missing = run();
    assert.equal(missing.status, 2);
    assert.match(missing.stderr, /no ledger snapshot at .*audit\.db yet/);
    writeFileSync(snapshot, "");
    chmodSync(snapshot, 0o000);
    const locked = run();
    assert.equal(locked.status, 2);
    assert.match(locked.stderr, /dev cannot read the ledger snapshot at .*audit\.db, though it is there/);
    assert.doesNotMatch(locked.stderr, /yet/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("gas: no command, or one it does not know, prints its usage", { skip }, () => {
  for (const args of [[], ["start"], ["status", "extra"], ["work", "extra"]]) {
    const r = gas(args);
    assert.equal(r.code, 2, args.join(" "));
    assert.match(r.err, /usage: gas claude \[--new-work \| --resume LEASE\] \[--ceiling ROW,...\|none\] \[--project DIR\] \| gas status \| gas work \| gas approve/, args.join(" "));
    assert.match(r.err, /\| gas ask \[list \| show ID \| answer ID TEXT \| approve ID \[DIGEST\] \| deny ID \| watch\]/, args.join(" "));
    assert.match(r.err, /\| gas log \[SESSION \| --last\] \[--all\] \[--json\] \| gas help$/m, args.join(" "));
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
    [["--new-work", "typo"], /--new-work takes no argument \(typo is extra\)/],
    [["--new-work", "--resume", "lease-1"], /one of --new-work or --resume LEASE \(--resume is extra\)/],
    [["--new-work", "--new-work"], /one of --new-work or --resume LEASE \(--new-work is extra\)/],
    [["--resume"], /--resume needs a LEASE/],
    [["--resume", ""], /--resume needs a LEASE/],
    [["--resume", "--new-work"], /--resume needs a LEASE/],
    [["--resume", "lease-1", "typo"], /--resume takes one LEASE \(typo is extra\)/],
    [["--resume", "lease-1", "--new-work"], /one of --new-work or --resume LEASE \(--new-work is extra\)/],
    [["--ceiling"], /--ceiling needs ROW,ROW,... or none/],
    [["--ceiling", "--new-work"], /--ceiling needs ROW,ROW,... or none/],
    [["--ceiling", "Research", "--ceiling", "none"], /one --ceiling ROWS \(--ceiling is extra\)/],
    [["--ceiling", "Research", "Testing"], /--ceiling takes one list of ROWS \(Testing is extra\)/],
  ]) {
    const r = gas(["claude", ...args]);
    assert.equal(r.code, 2, JSON.stringify(args));
    assert.match(r.err, why, JSON.stringify(args));
    assert.doesNotMatch(r.err, /needs a terminal/, `${JSON.stringify(args)} is refused before anything else`);
  }
  for (const args of [[], ["--new-work"], ["--resume", "lease-1"], ["--new-work", "--ceiling", "Investigation,Research"], ["--ceiling", "none"]]) {
    assert.match(gas(["claude", ...args]).err, /needs a terminal/, `${JSON.stringify(args)} parses`);
  }
});

test("gas claude --project: one existing directory, beside --new-work or --resume LEASE; anything else is refused before the door", { skip }, () => {
  const dir = mkdtempSync(join(tmpdir(), "gas-command-"));
  try {
    const checkout = join(dir, "checkout");
    const file = join(dir, "file");
    mkdirSync(checkout);
    writeFileSync(file, "");
    for (const [args, why] of [
      [["--project"], /--project needs a DIR/],
      [["--project", ""], /--project needs a DIR/],
      [["--project", "--new-work"], /--project needs a DIR/],
      [["--new-work", "--project"], /--project needs a DIR/],
      [["--project", join(dir, "missing")], /--project .*missing: not a directory/],
      [["--project", file], /--project .*file: not a directory/],
      [["--project", checkout, "typo"], /--project takes one DIR \(typo is extra\)/],
      [["--project", checkout, "--project", checkout], /one --project DIR \(--project is extra\)/],
      [["--project", checkout, "--interactive"], /unknown option --interactive/],
      [[`--project=${checkout}`], /unknown option --project=/],
      [["--new-work", "--project", checkout, "--resume", "lease-1"], /one of --new-work or --resume LEASE \(--resume is extra\)/],
      [["--resume", "lease-1", "--project", checkout, "typo"], /--project takes one DIR \(typo is extra\)/],
    ]) {
      const r = gas(["claude", ...args]);
      assert.equal(r.code, 2, JSON.stringify(args));
      assert.match(r.err, why, JSON.stringify(args));
      assert.doesNotMatch(r.err, /needs a terminal/, `${JSON.stringify(args)} is refused before anything else`);
    }
    for (const args of [
      ["--project", checkout],
      ["--new-work", "--project", checkout],
      ["--project", checkout, "--new-work"],
      ["--resume", "lease-1", "--project", checkout],
      ["--project", checkout, "--resume", "lease-1"],
    ]) {
      assert.match(gas(["claude", ...args]).err, /needs a terminal/, `${JSON.stringify(args)} parses`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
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

test("gas ask: refused, and says why, without the approver's developer socket, or for anyone but the desk user", { skip }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "gas-command-"));
  const sock = join(dir, "requester.sock");
  try {
    const none = gas(["ask", "list"], { APPROVER_REQUESTER_SOCKET: sock });
    assert.equal(none.code, 2);
    assert.match(none.err, /no approver for developers at .*requester\.sock: the install has no --approver/);
    const server = net.createServer();
    await new Promise((r) => server.listen(sock, r));
    try {
      const inGroup = spawnSync("id", ["-nG"], { encoding: "utf8" }).stdout.split(/\s+/).includes("gas-session");
      const r = gas(["ask", "list"], { APPROVER_REQUESTER_SOCKET: sock });
      if (!inGroup) {
        assert.equal(r.code, 2);
        assert.match(r.err, /is not the desk user \(group gas-session\): gas ask answers for the desk user's session/);
      } else {
        assert.doesNotMatch(r.err, /not the desk user|no approver/, "the desk user gets past both checks");
      }
    } finally {
      server.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

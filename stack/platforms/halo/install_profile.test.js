// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The installer's profile question: a fresh install without --profile, at a
// terminal, asks production or dev; anything else is asked again, and no
// answer installs nothing.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const INSTALL = fileURLToPath(new URL("./install_service_accounts.sh", import.meta.url));
const skip = process.platform === "win32" ? "the installer is bash" : false;
const text = readFileSync(INSTALL, "utf8");

function choose(input) {
  const fn = text.match(/^choose_profile\(\)\{[\s\S]*?^\}$/m)?.[0];
  assert.ok(fn, "choose_profile is in the installer");
  const script = [
    'die(){ echo "install_service_accounts: $*" >&2; exit 2; }',
    "declare -A FROM=()",
    'PROFILE=""',
    fn,
    'choose_profile; echo "$PROFILE ${FROM[PROFILE]}"',
  ].join("\n");
  return spawnSync("/bin/bash", ["-c", script], { input, encoding: "utf8" });
}

test("the profile question takes Enter as production, and 1, 2 or the name", { skip }, () => {
  for (const [input, want] of [["\n", "production"], ["1\n", "production"], ["production\n", "production"], ["2\n", "dev"], ["dev\n", "dev"]]) {
    const r = choose(input);
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout.trim(), `${want} asked`, `answer ${JSON.stringify(input)}`);
    assert.match(r.stderr, /1\) production/);
    assert.match(r.stderr, /2\) dev/);
  }
});

test("the profile question asks again on anything else", { skip }, () => {
  const r = choose("prod\nProduction\n2\n");
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout.trim(), "dev asked");
  assert.equal(r.stderr.match(/1 \(production\) or 2 \(dev\)/g)?.length, 2);
});

test("no answer to the profile question installs nothing", { skip }, () => {
  const r = choose("");
  assert.equal(r.status, 2);
  assert.match(r.stderr, /no profile chosen: give --profile production\|dev/);
});

test("only a fresh install at a terminal without --profile is asked", () => {
  const ask = text.indexOf('[ -n "$PROFILE" ] || [ ! -t 0 ] || [ ! -t 2 ] || choose_profile');
  const upgradeKeeps = text.indexOf("installed PROFILE production");
  const defaulted = text.indexOf('"${PROFILE:=production}"');
  assert.ok(ask > 0, "the question is guarded by --profile and a terminal");
  assert.ok(upgradeKeeps > 0 && upgradeKeeps < ask, "an upgrade has its installed profile before the question");
  assert.ok(defaulted > ask, "with no terminal the default is still production");
});

// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The installer's profile: a fresh install without --profile, at a terminal,
// asks production or dev; anything else is asked again, and no answer
// installs nothing. With no terminal it is production. An upgrade keeps the
// installed profile, and stops on one that is neither production nor dev.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const INSTALL = fileURLToPath(new URL("./install_service_accounts.sh", import.meta.url));
const skip = process.platform === "win32" ? "the installer is bash" : false;
const text = readFileSync(INSTALL, "utf8");

function fn(name) {
  const body = text.match(new RegExp(`^${name}\\(\\)\\{[\\s\\S]*?^\\}$`, "m"))?.[0];
  assert.ok(body, `${name} is in the installer`);
  return body;
}

/** The installer's own functions, run with PROFILE preset and `call` after them. */
function script(profile, call) {
  return [
    'die(){ echo "install_service_accounts: $*" >&2; exit 2; }',
    "declare -A FROM=()",
    `PROFILE=${JSON.stringify(profile)}`,
    'OLD_GW="/etc/gas/gateway.env"',
    fn("installed"),
    fn("keep_profile"),
    fn("choose_profile"),
    fn("pick_profile"),
    call,
  ].join("\n");
}

function bash(src, input = "") {
  return spawnSync("/bin/bash", ["-c", src], { input, encoding: "utf8" });
}

function choose(input) {
  return bash(script("", 'choose_profile; echo "$PROFILE ${FROM[PROFILE]}"'), input);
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

test("with no terminal there is no question, and the profile is production", { skip }, () => {
  const r = bash(script("", 'pick_profile; echo "$PROFILE ${FROM[PROFILE]:-default}"'), "2\n");
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout.trim(), "production default");
  assert.doesNotMatch(r.stderr, /Which profile/);
});

test("a profile already chosen is not asked again", { skip }, () => {
  for (const want of ["production", "dev"]) {
    const r = bash(script(want, 'pick_profile; echo "$PROFILE"'), "1\n");
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout.trim(), want);
    assert.doesNotMatch(r.stderr, /Which profile/);
  }
});

const hasScript = !skip && bash("command -v script").status === 0;

test("at a terminal without --profile the question is asked", { skip: skip || (!hasScript && "util-linux script is missing") }, (t) => {
  const dir = mkdtempSync(join(tmpdir(), "install-profile-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, "pick.sh");
  writeFileSync(file, script("", 'pick_profile; echo "picked=$PROFILE ${FROM[PROFILE]}"'));
  const r = spawnSync("script", ["-qec", `/bin/bash ${file}`, "/dev/null"], { input: "2\n", encoding: "utf8" });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /Which profile/);
  assert.match(r.stdout, /picked=dev asked/);
});

test("an upgrade keeps production, and dev or no GAS_PROFILE as dev", { skip }, () => {
  for (const [installed, want] of [["production", "production"], ["dev", "dev"], ["", "dev"]]) {
    const r = bash(script("", `keep_profile ${JSON.stringify(installed)}; echo "$PROFILE \${FROM[PROFILE]}"`));
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout.trim(), `${want} installed`, `GAS_PROFILE=${JSON.stringify(installed)}`);
  }
});

test("an upgrade stops on an installed GAS_PROFILE that is neither production nor dev", { skip }, () => {
  for (const installed of ["Production", "prod", "staging"]) {
    const r = bash(script("", `keep_profile ${JSON.stringify(installed)}; echo "kept $PROFILE"`));
    assert.equal(r.status, 2, `GAS_PROFILE=${installed}: ${r.stdout}`);
    assert.equal(r.stdout, "");
    assert.match(r.stderr, new RegExp(`GAS_PROFILE=${installed}, which is neither production nor dev: give --profile production\\|dev`));
  }
});

test("an upgrade given --profile takes it over a bad installed GAS_PROFILE", { skip }, () => {
  const r = bash(script("dev", 'keep_profile Production; echo "$PROFILE"'));
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout.trim(), "dev");
});

test("the installer keeps the upgrade's profile first, and asks only after the required flags are checked", () => {
  const keep = text.indexOf('keep_profile "$(env_last "$OLD_GW" GAS_PROFILE)"');
  const pick = text.search(/^pick_profile$/m);
  const lastRequired = text.indexOf('die "--witness-pubkey');
  const checked = text.indexOf('case "$PROFILE" in production|dev)');
  assert.ok(keep > 0, "an upgrade reads gateway.env's GAS_PROFILE through keep_profile");
  assert.ok(pick > keep, "an upgrade has its installed profile before the question");
  assert.ok(pick > lastRequired, "a missing required flag is reported before the question");
  assert.ok(checked > pick, "the profile is checked after it is picked");
});

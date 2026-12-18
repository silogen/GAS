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

import { authorityFixture } from "../../shared/authority_test_support.js";

const INSTALL = fileURLToPath(new URL("./install_service_accounts.sh", import.meta.url));
const STACK = fileURLToPath(new URL("../../", import.meta.url));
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
    `NODE=${JSON.stringify(process.execPath)}`,
    `STACK=${JSON.stringify(STACK)}`,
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

function keep(t, profile, text) {
  const dir = mkdtempSync(join(tmpdir(), "installed-profile-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, "gateway.env");
  if (text !== null) writeFileSync(file, text);
  return bash(script(profile, `keep_profile ${JSON.stringify(file)}; echo "$PROFILE \${FROM[PROFILE]-}"`));
}

test("an upgrade reads the effective profile from the installed environment file", { skip }, (t) => {
  for (const [text, want] of [
    ["GAS_PROFILE=production\n", "production"],
    ["GAS_PROFILE=dev\n", "dev"],
    ["AXIS_USER=developer\n", "dev"],
    ["GAS_PROFILE=dev\n  GAS_PROFILE \t= 'production' \t\n", "production"],
    ['GAS_PROFILE=" production "\n', "production"],
  ]) {
    const r = keep(t, "", text);
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout.trim(), `${want} installed`, JSON.stringify(text));
  }
});

test("an upgrade stops on an installed GAS_PROFILE that is neither production nor dev", { skip }, (t) => {
  for (const installed of ["Production", "prod", "staging"]) {
    const r = keep(t, "", `GAS_PROFILE=${installed}\n`);
    assert.equal(r.status, 2, `GAS_PROFILE=${installed}: ${r.stdout}`);
    assert.equal(r.stdout, "");
    assert.ok(r.stderr.includes(`GAS_PROFILE=${JSON.stringify(installed)} is not a profile`));
    assert.match(r.stderr, /give --profile production\|dev/);
  }
});

test("an upgrade refuses if it cannot read the installed profile", { skip }, (t) => {
  const r = keep(t, "", null);
  assert.equal(r.status, 2);
  assert.equal(r.stdout, "");
  assert.match(r.stderr, /cannot keep the installed profile/);
});

test("an upgrade needs an explicit profile for unsupported environment file syntax", { skip }, (t) => {
  for (const text of [
    "GAS_PROFILE=production\nGAS_NOTE='several\nlines'\n",
    "GAS_PROFILE=production\nGAS_NOTE=line\\\ncontinued\n",
    "GAS_PROFILE=produc\\tion\n",
  ]) {
    const r = keep(t, "", text);
    assert.equal(r.status, 2, r.stderr);
    assert.equal(r.stdout, "");
    assert.match(r.stderr, /cannot determine profile.*syntax/);
    assert.match(r.stderr, /give --profile production\|dev/);
  }
});

test("an upgrade given --profile takes it over a bad installed GAS_PROFILE", { skip }, (t) => {
  const r = keep(t, "dev", "GAS_PROFILE=Production\n");
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout.trim(), "dev");
});

test("installer authority preflight stages the input anchors and ignores the caller's profile", { skip }, (t) => {
  const f = authorityFixture(t);
  const r = bash(script("dev", `
    ${fn("broker_authority_report")}
    export GAS_PROFILE=prod
    REAL_NODE="$NODE" NODE=probe
    MANIFEST_SRC=${JSON.stringify(f.manifest)}
    ANCHORS_SRC=${JSON.stringify(f.anchorsPath)}
    HALO_DIR=${JSON.stringify(f.policies)}
    probe(){
      [ "$GAS_PROFILE" = production ] || return 21
      [ "$GAS_AUTHORITY_ANCHORS" != "$ANCHORS_SRC" ] || return 22
      cmp -s "$GAS_AUTHORITY_ANCHORS" "$ANCHORS_SRC" || return 23
      # On non-root CI, verify the signature and pins without the root-owner
      # check; the installed helper runs as root and uses production above.
      if [ "$(id -u)" -eq 0 ]; then "$REAL_NODE" "$@"; else GAS_PROFILE=dev "$REAL_NODE" "$@"; fi
    }
    broker_authority_report ${JSON.stringify(f.catalog)} || exit "$?"
    printf 'caller=%s gateway=%s\\n' "$GAS_PROFILE" "$PROFILE"
  `));
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /\[authority\] OK authority manifest/);
  assert.match(r.stdout, /caller=prod gateway=dev/);
});

test("--self-approve defaults to catalog only on a fresh dev install with an approver; a flag or the installed value stays", { skip }, () => {
  const pick = (mode, profile, approvers, given) =>
    bash(
      [
        `MODE=${mode} PROFILE=${profile} SELF_APPROVE=${JSON.stringify(given)}`,
        `APPROVERS=(${approvers.join(" ")})`,
        fn("pick_self_approve"),
        'pick_self_approve; echo "$SELF_APPROVE"',
      ].join("\n"),
    ).stdout.trim();
  assert.equal(pick("fresh", "dev", ["bob"], ""), "catalog");
  assert.equal(pick("fresh", "production", ["bob"], ""), "off", "production stays off unless --self-approve is given");
  assert.equal(pick("fresh", "dev", [], ""), "off", "no approver service, nothing to approve on");
  assert.equal(pick("upgrade", "dev", ["bob"], ""), "off", "an upgrade with nothing installed keeps it off");
  for (const given of ["off", "ExecuteLocal", "WriteCapable", "catalog"]) {
    assert.equal(pick("fresh", "dev", ["bob"], given), given, `--self-approve ${given}, or installed`);
    assert.equal(pick("upgrade", "production", ["bob"], given), given);
  }
  const picked = text.search(/^pick_self_approve$/m);
  assert.ok(picked > text.search(/^pick_profile$/m), "the default reads the picked profile");
  assert.ok(picked < text.indexOf('case "$SELF_APPROVE" in off|ExecuteLocal|WriteCapable|catalog)'), "and is checked like a flag");
});

test("the installer keeps the upgrade's profile first, and asks only after the required flags are checked", () => {
  const keep = text.indexOf('then keep_profile "$OLD_GW"; fi');
  const pick = text.search(/^pick_profile$/m);
  const lastRequired = text.indexOf('die "--witness-pubkey');
  const checked = text.indexOf('case "$PROFILE" in production|dev)');
  assert.ok(keep > 0, "an upgrade reads gateway.env's GAS_PROFILE through keep_profile");
  assert.ok(pick > keep, "an upgrade has its installed profile before the question");
  assert.ok(pick > lastRequired, "a missing required flag is reported before the question");
  assert.ok(checked > pick, "the profile is checked after it is picked");
});

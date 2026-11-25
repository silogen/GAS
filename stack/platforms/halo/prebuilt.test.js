// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A Linux release (pack_release.sh): get-gas.sh unpacks only the archive its
// release's SHA256SUMS names and, from a release, only one release.yml
// attested for that tag; prebuilt_verify refuses a prebuilt file that is
// not the one packed, microvm_inputs is the same on every host, and env.sh
// takes GAS_PREBUILT from the tree, never from the caller.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const HALO = fileURLToPath(new URL(".", import.meta.url));
const GET = join(HALO, "get-gas.sh");
const PREBUILT = join(HALO, "prebuilt.sh");
const skip = process.platform === "win32" ? "a Linux release" : false;

function bash(script, args = [], env = {}) {
  return spawnSync("/bin/bash", ["-c", script, "bash", ...args], { encoding: "utf8", env: { ...process.env, ...env } });
}

function scratch(t) {
  const dir = mkdtempSync(join(tmpdir(), "gas-release-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

// A release dir with gas-v0.1.0-linux-x86_64.tar.gz, whose install.sh writes
// its arguments to ran, and SHA256SUMS.
function release(dir) {
  const src = join(dir, "src", "gas-v0.1.0");
  mkdirSync(src, { recursive: true });
  writeFileSync(join(src, ".gas-ref"), "0123456789ab\n");
  writeFileSync(join(src, "install.sh"), '#!/usr/bin/env bash\necho "$*" > "$(dirname "$0")/ran"\n', { mode: 0o755 });
  const rel = join(dir, "rel");
  mkdirSync(rel);
  const tgz = "gas-v0.1.0-linux-x86_64.tar.gz";
  const r = bash('tar -C "$1" -czf "$2/$3" gas-v0.1.0 && (cd "$2" && sha256sum "$3" > SHA256SUMS)', [join(dir, "src"), rel, tgz]);
  assert.equal(r.status, 0, r.stderr);
  return { rel, tgz };
}

function getGas(rel, out, extra = []) {
  return spawnSync("/bin/bash", [GET, "--from", rel, "--version", "v0.1.0", "--dir", out, ...extra], { encoding: "utf8" });
}

test("get-gas.sh unpacks the archive SHA256SUMS names and runs its install.sh with the arguments after --", { skip }, (t) => {
  const dir = scratch(t);
  const { rel } = release(dir);
  const out = join(dir, "gas");
  const r = getGas(rel, out, ["--", "--no-router", "--no-service"]);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(readFileSync(join(out, ".gas-ref"), "utf8"), "0123456789ab\n");
  assert.equal(readFileSync(join(out, "ran"), "utf8"), "--no-router --no-service\n");

  const only = join(dir, "only");
  assert.equal(getGas(rel, only, ["--no-install"]).status, 0);
  assert.ok(existsSync(join(only, "install.sh")));
  assert.ok(!existsSync(join(only, "ran")), "--no-install runs nothing");
});

test("get-gas.sh unpacks nothing when the archive is not the one SHA256SUMS names, or SHA256SUMS names none", { skip }, (t) => {
  const dir = scratch(t);
  const { rel, tgz } = release(dir);
  const sums = join(rel, "SHA256SUMS");
  const good = readFileSync(sums, "utf8");

  writeFileSync(sums, `${"0".repeat(64)}  ${tgz}\n`);
  let r = getGas(rel, join(dir, "a"));
  assert.equal(r.status, 1);
  assert.match(r.stderr, /is not the one v0\.1\.0's SHA256SUMS names/);
  assert.ok(!existsSync(join(dir, "a")));

  writeFileSync(sums, good.replace(tgz, "gas-v0.1.0-other.tar.gz"));
  r = getGas(rel, join(dir, "b"));
  assert.equal(r.status, 1);
  assert.match(r.stderr, /names no gas-v0\.1\.0-linux-x86_64\.tar\.gz/);
  assert.ok(!existsSync(join(dir, "b")));
});

test("get-gas.sh refuses an existing --dir and a version that is not vX.Y.Z", { skip }, (t) => {
  const dir = scratch(t);
  const { rel } = release(dir);
  mkdirSync(join(dir, "there"));
  let r = getGas(rel, join(dir, "there"));
  assert.equal(r.status, 2);
  assert.match(r.stderr, /exists/);

  r = spawnSync("/bin/bash", [GET, "--from", rel, "--version", "../v0.1.0", "--dir", join(dir, "x")], { encoding: "utf8" });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /is not a GAS release/);
  r = spawnSync("/bin/bash", [GET, "--from", rel, "--dir", join(dir, "y")], { encoding: "utf8" });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /--from needs --version/);
});

// A gh that serves rel as the release and answers attestation verify with
// GH_ATTEST_RC; each call is a line of GH_LOG.
function fakeGh(dir, rel) {
  const bin = join(dir, "bin");
  mkdirSync(bin);
  writeFileSync(join(bin, "gh"), `#!/usr/bin/env bash
echo "$*" >> "$GH_LOG"
case "$1 $2" in
  "release download") while [ $# -gt 0 ]; do [ "$1" = -D ] && d="$2"; shift; done; cp "${rel}"/* "$d"/ ;;
  "attestation verify") [ "$3" = --help ] && exit "\${GH_NO_ATTEST:-0}"; exit "\${GH_ATTEST_RC:-0}" ;;
  *) exit 9 ;;
esac
`, { mode: 0o755 });
  const log = join(dir, "gh.log");
  return (out, env = {}) => {
    rmSync(log, { force: true });
    const r = spawnSync("/bin/bash", [GET, "--version", "v0.1.0", "--dir", out, "--no-install"], {
      encoding: "utf8", env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, GH_LOG: log, ...env },
    });
    return { ...r, gh: existsSync(log) ? readFileSync(log, "utf8") : "" };
  };
}

test("get-gas.sh from a release unpacks only an archive with release.yml's provenance for that tag", { skip }, (t) => {
  const dir = scratch(t);
  const { rel, tgz } = release(dir);
  const getRelease = fakeGh(dir, rel);

  let r = getRelease(join(dir, "ok"));
  assert.equal(r.status, 0, r.stderr);
  assert.ok(existsSync(join(dir, "ok", "install.sh")));
  const verify = r.gh.split("\n").find((l) => l.startsWith("attestation verify ") && !l.includes("--help"));
  assert.ok(verify, r.gh);
  assert.match(verify, new RegExp(`/${tgz} -R silogen/GAS `));
  assert.match(verify, / --signer-workflow silogen\/GAS\/\.github\/workflows\/release\.yml /);
  assert.match(verify, / --source-ref refs\/tags\/v0\.1\.0 /);
  assert.match(verify, / --deny-self-hosted-runners$/);

  r = getRelease(join(dir, "unsigned"), { GH_ATTEST_RC: "1" });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /has no provenance from silogen\/GAS's release\.yml for v0\.1\.0/);
  assert.ok(!existsSync(join(dir, "unsigned")));

  r = getRelease(join(dir, "oldgh"), { GH_NO_ATTEST: "1" });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /update gh/);
  assert.ok(!existsSync(join(dir, "oldgh")));

  writeFileSync(join(rel, "SHA256SUMS"), `${"0".repeat(64)}  ${tgz}\n`);
  r = getRelease(join(dir, "swapped"));
  assert.equal(r.status, 1);
  assert.doesNotMatch(r.gh, /attestation verify .*\.tar\.gz/, "the checksum fails first");
  assert.ok(!existsSync(join(dir, "swapped")));
});

test("prebuilt_verify passes the files packed and refuses a changed, a missing or an unlisted set", { skip }, (t) => {
  const dir = scratch(t);
  mkdirSync(join(dir, "prebuilt", "axis"), { recursive: true });
  mkdirSync(join(dir, "stack", "target"), { recursive: true });
  writeFileSync(join(dir, "prebuilt", "axis", "axis"), "axis\n");
  writeFileSync(join(dir, "stack", "target", "sandbox-helper"), "helper\n");
  const pack = bash('cd "$1" && sha256sum prebuilt/axis/axis stack/target/sandbox-helper > prebuilt/SHA256SUMS', [dir]);
  assert.equal(pack.status, 0, pack.stderr);
  const verify = () => bash('. "$1" && prebuilt_verify "$2"', [PREBUILT, join(dir, "prebuilt")]);

  assert.equal(verify().status, 0, verify().stderr);

  writeFileSync(join(dir, "stack", "target", "sandbox-helper"), "other\n");
  let r = verify();
  assert.equal(r.status, 1);
  assert.match(r.stderr, /FATAL: the release's prebuilt files are not the ones it was packed with/);
  writeFileSync(join(dir, "stack", "target", "sandbox-helper"), "helper\n");

  rmSync(join(dir, "prebuilt", "axis", "axis"));
  assert.equal(verify().status, 1, "a missing file");
  writeFileSync(join(dir, "prebuilt", "axis", "axis"), "axis\n");

  writeFileSync(join(dir, "prebuilt", "SHA256SUMS"), "");
  assert.equal(verify().status, 1, "a SHA256SUMS that names nothing");
});

test("microvm_inputs is the same in every locale, and changes with axis or a sandbox source", { skip }, (t) => {
  const sbx = scratch(t);
  mkdirSync(join(sbx, "guest"));
  mkdirSync(join(sbx, "crates", "x"), { recursive: true });
  writeFileSync(join(sbx, "Cargo.lock"), "lock\n");
  writeFileSync(join(sbx, "guest", "Containerfile"), "FROM x\n");
  // C sorts a-c before ab; en_US collation ignores the dash and does not.
  writeFileSync(join(sbx, "crates", "x", "a-c"), "1\n");
  writeFileSync(join(sbx, "crates", "x", "ab"), "2\n");
  const axis = join(sbx, "axis");
  writeFileSync(axis, "axis\n");
  const inputs = (env = {}) => {
    const r = bash('. "$1" && microvm_inputs "$2" "$3"', [PREBUILT, axis, sbx], env);
    assert.equal(r.status, 0, r.stderr);
    return r.stdout;
  };
  const c = inputs({ LC_ALL: "C" });
  assert.equal(c.split("\n").filter(Boolean).length, 2);
  if (!/^en_US\.utf-?8$/im.test(bash("locale -a").stdout)) {
    t.diagnostic("en_US.UTF-8 is not installed here: its case sorts as C does, so it shows nothing");
  }
  assert.equal(inputs({ LC_ALL: "en_US.UTF-8", LANG: "en_US.UTF-8" }), c);
  assert.equal(inputs({ LC_ALL: "", LANG: "C.UTF-8" }), c);

  writeFileSync(join(sbx, "crates", "x", "ab"), "3\n");
  assert.notEqual(inputs(), c, "a sandbox source");
  writeFileSync(join(sbx, "crates", "x", "ab"), "2\n");
  writeFileSync(axis, "other axis\n");
  assert.notEqual(inputs(), c, "axis");
});

test("env.sh sets GAS_PREBUILT from the tree it is in, whatever the caller set", { skip }, (t) => {
  const dir = scratch(t);
  const halo = join(dir, "stack", "platforms", "halo");
  mkdirSync(halo, { recursive: true });
  copyFileSync(join(HALO, "env.sh"), join(halo, "env.sh"));
  copyFileSync(join(HALO, "versions.env"), join(halo, "versions.env"));
  const env = { HOME: dir, NVM_DIR: join(dir, "no-nvm"), HALO_TOOLS: join(dir, "tools"), GAS_PREBUILT: "/elsewhere/prebuilt" };
  const show = (envFile) => {
    const r = bash('. "$1" >/dev/null 2>&1; printf %s "$GAS_PREBUILT"', [envFile], env);
    assert.equal(r.status, 0, r.stderr);
    return r.stdout;
  };

  assert.equal(show(join(halo, "env.sh")), "", "a tree with no prebuilt/ builds its own");
  assert.equal(show(join(HALO, "env.sh")), "", "this clone");
  mkdirSync(join(dir, "prebuilt"));
  writeFileSync(join(dir, "prebuilt", "SHA256SUMS"), "");
  assert.equal(show(join(halo, "env.sh")), join(dir, "prebuilt"));
});

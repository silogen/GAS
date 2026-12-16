// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A Linux release (pack_release.sh): get-gas.sh unpacks only the archive its
// release's SHA256SUMS names and, from a release, only one release.yml
// attested for that tag; prebuilt_verify refuses a prebuilt file that is
// not the one packed, microvm_inputs is the same on every host, env.sh
// takes GAS_PREBUILT from the tree, never from the caller, and
// build_release.sh refuses what pack_release.sh would before it builds,
// stops on an AXIS that is not its sha256's, and keeps a kernel only while it
// is the pinned one with Landlock.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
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
function release(dir, version = "v0.1.0") {
  const src = join(dir, "src", `gas-${version}`);
  mkdirSync(src, { recursive: true });
  writeFileSync(join(src, ".gas-ref"), "0123456789ab\n");
  writeFileSync(join(src, "install.sh"), '#!/usr/bin/env bash\necho "$*" > "$(dirname "$0")/ran"\n', { mode: 0o755 });
  const rel = join(dir, "rel");
  mkdirSync(rel);
  const tgz = `gas-${version}-linux-x86_64.tar.gz`;
  const r = bash('tar -C "$1" -czf "$2/$3" "$4" && (cd "$2" && sha256sum "$3" > SHA256SUMS)', [join(dir, "src"), rel, tgz, `gas-${version}`]);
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

// A gh that serves rel's files as the release, GH_RELEASES as the release list (or
// GH_RELEASES_PAGES, its pages), and answers attestation verify with
// GH_ATTEST_RC; each call is a line of GH_LOG. As gh does, the list is its
// first page unless --paginate, which runs --jq on each page in turn, and
// GH_API_ERR fails page GH_API_ERR_PAGE (1).
function fakeGh(dir, rel, args = ["--version", "v0.1.0"]) {
  const bin = join(dir, "bin");
  mkdirSync(bin);
  writeFileSync(join(bin, "gh"), `#!/usr/bin/env bash
echo "$*" >> "$GH_LOG"
case "$1 $2" in
  "release download") while [ $# -gt 0 ]; do [ "$1" = -D ] && d="$2"; shift; done; cp "${rel}"/* "$d"/ ;;
  "attestation verify") [ "$3" = --help ] && exit "\${GH_NO_ATTEST:-0}"; exit "\${GH_ATTEST_RC:-0}" ;;
  "api "*)
    shift; n=1
    [ "$1" = --paginate ] && { n=; shift; }
    [ "$1" = "repos/silogen/GAS/releases?per_page=100" ] && [ "$2" = --jq ] || exit 9
    one="\${GH_RELEASES:-[]}"; pages="\${GH_RELEASES_PAGES:-[$one]}"
    for ((i = 0; i < \${n:-$(jq length <<<"$pages")}; i++)); do
      if [ -n "\${GH_API_ERR:-}" ] && [ "$((i + 1))" = "\${GH_API_ERR_PAGE:-1}" ]; then echo "$GH_API_ERR" >&2; exit 4; fi
      jq -c ".[$i]" <<<"$pages" | jq -r "$3" || exit 5
    done ;;
  *) exit 9 ;;
esac
`, { mode: 0o755 });
  const log = join(dir, "gh.log");
  return (out, env = {}) => {
    rmSync(log, { force: true });
    const r = spawnSync("/bin/bash", [GET, ...args, "--dir", out, "--no-install"], {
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
  assert.match(r.gh, /^release download v0\.1\.0 .* -p gas-v0\.1\.0\.sigstore\.json /m);
  assert.match(verify, / -R silogen\/GAS --limit 1000 /, "a release without a bundle: GitHub's newest 1000, not gh's default 30");
  assert.doesNotMatch(verify, /--bundle/);

  writeFileSync(join(rel, "gas-v0.1.0.sigstore.json"), "{}\n");
  r = getRelease(join(dir, "bundled"));
  assert.equal(r.status, 0, r.stderr);
  const bundled = r.gh.split("\n").find((l) => l.startsWith("attestation verify ") && !l.includes("--help"));
  assert.match(bundled, / -R silogen\/GAS --bundle \S+\/gas-v0\.1\.0\.sigstore\.json --signer-workflow /, "the release's own bundle");
  assert.doesNotMatch(bundled, /--limit/);
  r = getRelease(join(dir, "badbundle"), { GH_ATTEST_RC: "1" });
  assert.equal(r.status, 1);
  assert.equal(r.gh.split("\n").filter((l) => l.startsWith("attestation verify ") && !l.includes("--help")).length, 1,
    "a bundle that fails is not retried as a lookup");
  assert.ok(!existsSync(join(dir, "badbundle")));
  rmSync(join(rel, "gas-v0.1.0.sigstore.json"));

  const later = join(dir, "later");
  mkdirSync(later);
  const getLater = fakeGh(later, release(later, "v0.2.0").rel, ["--version", "v0.2.0"]);
  r = getLater(join(dir, "nobundle"));
  assert.equal(r.status, 1);
  assert.match(r.stderr, /v0\.2\.0 has no gas-v0\.2\.0\.sigstore\.json/, "only v0.1.0 may go without a bundle");
  assert.doesNotMatch(r.gh, /^attestation verify \//m, "nor is it looked up instead");
  assert.ok(!existsSync(join(dir, "nobundle")));

  r = getRelease(join(dir, "fork"), { GAS_RELEASE_REPO: "someone/GAS" });
  assert.equal(r.status, 0, r.stderr);
  assert.doesNotMatch(r.gh, /someone/, "the repository and its signer stay silogen/GAS");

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

test("get-gas.sh --nightly takes the newest nightly prerelease and checks it was built from main at that commit", { skip }, (t) => {
  const dir = scratch(t);
  const sha = "0123456789abcdef0123456789abcdef01234567";
  const { rel, tgz } = release(dir, `nightly-${sha}`);
  writeFileSync(join(rel, `gas-nightly-${sha}.sigstore.json`), "{}\n");
  const getNightly = fakeGh(dir, rel, ["--nightly"]);
  const releases = JSON.stringify([
    { tag_name: `nightly-${"f".repeat(40)}`, prerelease: true, draft: true, published_at: null },
    { tag_name: "v0.2.0-rc.1", prerelease: true, draft: false, published_at: "2026-12-05T06:00:00Z" },
    { tag_name: `nightly-${"e".repeat(40)}`, prerelease: true, draft: false, published_at: "2026-12-03T06:00:00Z" },
    { tag_name: `nightly-${sha}`, prerelease: true, draft: false, published_at: "2026-12-04T06:00:00Z" },
    { tag_name: "v0.1.0", prerelease: false, draft: false, published_at: "2026-12-02T14:58:17Z" },
  ]);

  let r = getNightly(join(dir, "ok"), { GH_RELEASES: releases });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.gh, new RegExp(`^release download nightly-${sha} `, "m"), "the last-published nightly, not a draft, an rc or the one listed first");
  const verify = r.gh.split("\n").find((l) => l.startsWith("attestation verify ") && !l.includes("--help"));
  assert.match(verify, new RegExp(`/${tgz} -R silogen/GAS --bundle \\S+/gas-nightly-${sha}\\.sigstore\\.json `));
  assert.match(verify, / --signer-workflow silogen\/GAS\/\.github\/workflows\/release\.yml /);
  assert.match(verify, new RegExp(` --source-ref refs/heads/main --source-digest ${sha} --deny-self-hosted-runners$`));

  r = getNightly(join(dir, "unsigned"), { GH_RELEASES: releases, GH_ATTEST_RC: "1" });
  assert.equal(r.status, 1);
  assert.ok(!existsSync(join(dir, "unsigned")));

  r = getNightly(join(dir, "none"), { GH_RELEASES: JSON.stringify([{ tag_name: "v0.1.0", prerelease: false, draft: false }]) });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /no nightly of silogen\/GAS to install/);

  r = getNightly(join(dir, "signedout"), { GH_RELEASES: releases, GH_API_ERR: "To get started with GitHub CLI, please run:  gh auth login" });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /gh auth login/, "gh's own error reaches the user");
  assert.match(r.stderr, /could not list the releases of silogen\/GAS/);
  assert.doesNotMatch(r.stderr, /no nightly/);
  assert.ok(!existsSync(join(dir, "signedout")));

  const pages = JSON.stringify([
    [
      { tag_name: "v0.2.0-rc.1", prerelease: true, draft: false, published_at: "2026-12-05T06:00:00Z" },
      { tag_name: `nightly-${"e".repeat(40)}`, prerelease: true, draft: false, published_at: "2026-12-03T06:00:00Z" },
    ],
    [{ tag_name: `nightly-${sha}`, prerelease: true, draft: false, published_at: "2026-12-04T06:00:00Z" }],
  ]);
  r = getNightly(join(dir, "paged"), { GH_RELEASES_PAGES: pages });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.gh, new RegExp(`^release download nightly-${sha} `, "m"), "the newest nightly on any page, not the first page's");

  r = getNightly(join(dir, "halfread"), { GH_RELEASES_PAGES: pages, GH_API_ERR: "HTTP 502: Bad Gateway", GH_API_ERR_PAGE: "2" });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /HTTP 502/);
  assert.match(r.stderr, /could not list the releases of silogen\/GAS/);
  assert.doesNotMatch(r.gh, /^release download /m, "a list read half way picks nothing");
  assert.ok(!existsSync(join(dir, "halfread")));

  for (const bad of [`nightly-${sha.slice(0, 12)}`, `nightly-${sha.toUpperCase()}`, `nightly-${sha}/../v0.1.0`]) {
    r = spawnSync("/bin/bash", [GET, "--from", rel, "--version", bad, "--dir", join(dir, "bad")], { encoding: "utf8" });
    assert.equal(r.status, 2, bad);
    assert.match(r.stderr, /is not a GAS release/);
  }
  r = spawnSync("/bin/bash", [GET, "--nightly", "--version", "v0.1.0", "--dir", join(dir, "both")], { encoding: "utf8" });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /--nightly or --version, not both/);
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
  rmSync(join(dir, "prebuilt", "SHA256SUMS"));
  assert.equal(verify().status, 1, "no SHA256SUMS");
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
  assert.equal(show(join(halo, "env.sh")), join(dir, "prebuilt"), "a release that lost its SHA256SUMS, which prebuilt_verify then refuses");
  writeFileSync(join(dir, "prebuilt", "SHA256SUMS"), "");
  assert.equal(show(join(halo, "env.sh")), join(dir, "prebuilt"));
});

test("in a release env.sh sends cargo's builds outside the tree, so they leave the packed binaries alone", { skip }, (t) => {
  const dir = scratch(t);
  const halo = join(dir, "stack", "platforms", "halo");
  mkdirSync(halo, { recursive: true });
  copyFileSync(join(HALO, "env.sh"), join(halo, "env.sh"));
  copyFileSync(join(HALO, "versions.env"), join(halo, "versions.env"));
  const tools = join(dir, "tools");
  const target = (extra = {}) => {
    const env = { HOME: dir, NVM_DIR: join(dir, "no-nvm"), HALO_TOOLS: tools, CARGO_TARGET_DIR: "", ...extra };
    const r = bash('. "$1" >/dev/null 2>&1; printf %s "${CARGO_TARGET_DIR-unset}"', [join(halo, "env.sh")], env);
    assert.equal(r.status, 0, r.stderr);
    return r.stdout;
  };

  assert.equal(target(), "", "a clone builds into its own target/");
  assert.equal(target({ CARGO_TARGET_DIR: join(tools, "cargo-target") }), "unset", "a clone sourced after a release builds in its own tree again");
  assert.equal(target({ CARGO_TARGET_DIR: "/mine" }), "/mine", "a clone keeps the caller's own target dir");
  mkdirSync(join(dir, "prebuilt"));
  writeFileSync(join(dir, "prebuilt", "SHA256SUMS"), "");
  assert.equal(target(), join(tools, "cargo-target"));
  assert.equal(target({ CARGO_TARGET_DIR: "/mine" }), "/mine", "the caller's own target dir");
});

test("in a release the router still builds its bindings into its own target/, where its link and start_router.sh find them", { skip }, (t) => {
  const dir = scratch(t);
  const halo = join(dir, "stack", "platforms", "halo");
  mkdirSync(halo, { recursive: true });
  for (const f of ["env.sh", "versions.env", "install_router.sh"]) copyFileSync(join(HALO, f), join(halo, f));
  mkdirSync(join(dir, "prebuilt"));
  writeFileSync(join(dir, "prebuilt", "SHA256SUMS"), "");

  const repo = join(dir, "router");
  const listen = ["src/semantic-router/cmd/runtime_bootstrap.go", "src/semantic-router/pkg/apiserver/server.go", "src/semantic-router/pkg/extproc/server.go"];
  for (const f of listen) {
    mkdirSync(join(repo, f, ".."), { recursive: true });
    writeFileSync(join(repo, f), 'addr := fmt.Sprintf(":%d", port)\n');
  }
  const git = (...args) => assert.equal(spawnSync("git", ["-C", repo, ...args], { encoding: "utf8" }).status, 0, args.join(" "));
  git("init", "-q");
  git("add", ".");
  git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "router");
  git("tag", "v0.3.0");

  // make records what the build was given and stops the install there.
  const bin = join(dir, "bin");
  mkdirSync(bin);
  for (const tool of ["cargo", "go"]) writeFileSync(join(bin, tool), "#!/bin/sh\nexit 0\n", { mode: 0o755 });
  const seen = join(dir, "make-saw");
  writeFileSync(join(bin, "make"), `#!/bin/sh\nprintf '%s' "\${CARGO_TARGET_DIR-unset}" > '${seen}'\nexit 1\n`, { mode: 0o755 });

  const tools = join(dir, "tools");
  for (const caller of ["", "/mine"]) {
    rmSync(seen, { force: true });
    const r = spawnSync("/bin/bash", [join(halo, "install_router.sh")], {
      encoding: "utf8",
      env: { PATH: `${bin}:${process.env.PATH}`, HOME: dir, NVM_DIR: join(dir, "no-nvm"), HALO_TOOLS: tools, ROUTER_REPO_DIR: repo, ROUTER_REF: "v0.3.0", CARGO_TARGET_DIR: caller },
    });
    assert.ok(existsSync(seen), `make build ran (caller ${JSON.stringify(caller)}): ${r.stderr}`);
    assert.equal(readFileSync(seen, "utf8"), "unset", `caller ${JSON.stringify(caller)}`);
  }
});

const BUILD = join(HALO, "build_release.sh");
const SBX = join(HALO, "..", "..", "isolation_sandbox");

// Packs <fake>/axis-linux-x86_64 as AXIS's nightly asset and its .sha256; returns the sha256.
function axisNightly(fake) {
  const r = bash('cd "$1" && tar -czf axis-linux-x86_64.tar.gz axis-linux-x86_64 && sha256sum axis-linux-x86_64.tar.gz > axis-linux-x86_64.tar.gz.sha256', [fake]);
  assert.equal(r.status, 0, r.stderr);
  return readFileSync(join(fake, "axis-linux-x86_64.tar.gz.sha256"), "utf8").split(" ")[0];
}

// A tree with build_release.sh and what it sources, stand-ins for the guest
// builds that log to $LOG (nothing runs a container), and a curl that serves
// $FAKE_AXIS. Returns the tree and a runner for its build_release.sh.
function buildTree(dir) {
  const root = join(dir, "tree");
  const halo = join(root, "stack", "platforms", "halo");
  const guest = join(root, "stack", "isolation_sandbox", "guest");
  mkdirSync(halo, { recursive: true });
  mkdirSync(guest, { recursive: true });
  for (const f of ["build_release.sh", "versions.env", "prebuilt.sh"]) copyFileSync(join(HALO, f), join(halo, f));
  copyFileSync(join(SBX, "guest", "kernel-config.fragment"), join(guest, "kernel-config.fragment"));
  writeFileSync(join(guest, "fetch-firecracker.sh"), 'echo firecracker >> "$LOG"; printf fc > "$1/firecracker"; printf ci > "$1/vmlinux"\n');
  writeFileSync(join(guest, "build-kernel.sh"), `echo "kernel $KERNEL_TAG" >> "$LOG"; mkdir -p "$1"
printf built > "$1/vmlinux"; echo CONFIG_SECURITY_LANDLOCK=y > "$1/vmlinux.config"; echo "$KERNEL_TAG" > "$1/vmlinux.tag"
`);
  writeFileSync(join(guest, "build-rootfs.sh"), 'echo "rootfs $AXIS_DIR" >> "$LOG"; printf rootfs > "$1/rootfs.ext4"\n');
  const bin = join(dir, "bin");
  mkdirSync(bin);
  writeFileSync(join(bin, "curl"), `#!/usr/bin/env bash
echo "curl $*" >> "$LOG"
while [ $# -gt 0 ]; do [ "$1" = -O ] && { cp "$FAKE_AXIS/\${2##*/}" . || exit 22; shift; }; shift; done
`, { mode: 0o755 });
  const fake = join(dir, "axis");
  mkdirSync(join(fake, "axis-linux-x86_64"), { recursive: true });
  writeFileSync(join(fake, "axis-linux-x86_64", "axis"), "#!/bin/sh\necho axis 0.0.0\n", { mode: 0o755 });
  writeFileSync(join(fake, "axis-linux-x86_64", "LICENSE"), "Apache-2.0\n");
  writeFileSync(join(fake, "axis-linux-x86_64", "THIRD_PARTY_NOTICES.md"), "# notices\n");
  const pin = axisNightly(fake);
  const log = join(dir, "log");
  const build = join(dir, "build");
  const run = (args, env = {}) => {
    rmSync(log, { force: true });
    const res = spawnSync("/bin/bash", [join(halo, "build_release.sh"), ...args], {
      encoding: "utf8",
      env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, LOG: log, FAKE_AXIS: fake, BUILD_DIR: build, AXIS_NIGHTLY_SHA256: pin, ...env },
    });
    return { ...res, log: existsSync(log) ? readFileSync(log, "utf8") : "" };
  };
  return { root, guest, fake, bin, build, run };
}

test("build_release.sh --kernel-key is the key CI cached the kernel under before it, and changes with what builds the kernel", { skip }, (t) => {
  const r = spawnSync("/bin/bash", [BUILD, "--kernel-key"], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  const before = bash(`cd "$1" && { grep -E 'GUEST_KERNEL_' stack/platforms/halo/versions.env
    cat stack/isolation_sandbox/guest/build-kernel.sh stack/isolation_sandbox/guest/kernel-config.fragment; } | sha256sum | cut -c1-16`,
  [join(HALO, "..", "..", "..")]);
  assert.equal(r.stdout, `guest-kernel-${before.stdout}`);

  const { guest, run } = buildTree(scratch(t));
  const key = run(["--kernel-key"]).stdout;
  assert.match(key, /^guest-kernel-[0-9a-f]{16}\n$/);
  assert.equal(run(["--kernel-key"]).stdout, key, "the same inputs give the same key");
  writeFileSync(join(guest, "kernel-config.fragment"), "CONFIG_X=y\n", { flag: "a" });
  const fragment = run(["--kernel-key"]).stdout;
  assert.notEqual(fragment, key, "a config fragment change");
  writeFileSync(join(guest, "build-kernel.sh"), "\n", { flag: "a" });
  assert.notEqual(run(["--kernel-key"]).stdout, fragment, "a build-kernel.sh change");
  assert.equal(run(["--kernel-key", "x"]).status, 2);
  assert.equal(run([]).status, 2);
});

test("build_release.sh refuses a version, an AXIS_REF or a tree pack_release.sh would, before it builds anything", { skip }, (t) => {
  const { root, build, run } = buildTree(scratch(t));
  const git = (...args) => spawnSync("git", ["-C", root, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", ...args],
    { encoding: "utf8", env: { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null" } });
  assert.equal(git("init", "-q").status, 0);
  assert.equal(git("add", "-A").status, 0);
  assert.equal(git("commit", "-qm", "tree").status, 0);
  const refused = (args, why, env = {}) => {
    const r = run(args, env);
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, why);
    assert.equal(r.log, "", "nothing fetched or built");
    assert.ok(!existsSync(build));
  };

  refused(["1.0", join(root, "out")], /version 1\.0 is not vX\.Y\.Z/);
  refused([`nightly-${"a".repeat(40)}`, join(root, "out")], /is not this tree's commit/);
  refused(["nightly-abc", join(root, "out")], /is not vX\.Y\.Z or nightly-<commit>/);
  refused(["v0.1.0", join(root, "out")], /AXIS_REF main is not a commit/, { AXIS_REF: "main" });
  writeFileSync(join(root, "stack", "platforms", "halo", "versions.env"), "\n", { flag: "a" });
  refused(["v0.1.0", join(root, "out")], /the tree has uncommitted changes/);
  assert.equal(git("checkout", "-q", "--", ".").status, 0);
  mkdirSync(join(root, "stack", "isolation_sandbox", "crates"));
  writeFileSync(join(root, "stack", "isolation_sandbox", "crates", "new.rs"), "\n");
  refused(["v0.1.0", join(root, "out")], /untracked files under stack\/isolation_sandbox\/crates or guest/);
  rmSync(join(root, "stack", "isolation_sandbox", "crates"), { recursive: true });

  const nodebugfs = join(root, "..", "nodebugfs");
  mkdirSync(nodebugfs);
  for (const tool of ["git", "dirname"]) symlinkSync(bash(`command -v ${tool}`).stdout.trim(), join(nodebugfs, tool));
  refused(["v0.1.0", join(root, "out")], /no debugfs \(e2fsprogs\)/, { PATH: nodebugfs });
  const debugfs = bash("command -v debugfs").stdout.trim();
  if (debugfs) {
    symlinkSync(debugfs, join(nodebugfs, "debugfs"));
    refused(["v0.1.0", join(root, "out")], /no jq/, { PATH: nodebugfs });
  }
});

test("build_release.sh --microvm puts the kernel over Firecracker's, and keeps it only while it is the pinned one with Landlock", { skip }, (t) => {
  const { fake, build, run } = buildTree(scratch(t));
  const tag = bash('. "$1" && printf %s "$GUEST_KERNEL_TAG"', [join(HALO, "versions.env")]).stdout;
  const kernel = join(build, "kernel");
  const vm = join(build, "microvm");
  const built = (why) => {
    const r = run(["--microvm"]);
    assert.equal(r.status, 0, r.stderr);
    assert.equal(readFileSync(join(vm, "vmlinux"), "utf8"), "built", "the kernel with Landlock, not Firecracker's");
    assert.match(r.log, new RegExp(`^rootfs ${build}/axis-linux-x86_64$`, "m"), "the rootfs with the AXIS it fetched");
    return r.log.includes(`kernel ${tag}\n`);
  };

  assert.ok(built(), "a first build");
  assert.ok(!built(), "kept");
  writeFileSync(join(kernel, "vmlinux.tag"), "microvm-kernel-other\n");
  assert.ok(built(), "another tag");
  writeFileSync(join(kernel, "vmlinux.config"), "# CONFIG_SECURITY_LANDLOCK is not set\n");
  assert.ok(built(), "no Landlock");
  writeFileSync(join(kernel, ".key"), "guest-kernel-0000000000000000\n");
  assert.ok(built(), "built with other inputs");
  rmSync(join(kernel, ".key"));
  assert.ok(!built(), "a CI cache saved before .key, which has none");

  // The asset and the sha256 beside it swapped together: versions.env's pin still refuses it.
  let r = run(["--microvm"], { AXIS_NIGHTLY_SHA256: "0".repeat(64) });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /no AXIS nightly of [0-9a-f]{40} that matches its sha256 and versions\.env's AXIS_NIGHTLY_SHA256/);
  assert.doesNotMatch(r.log, /^(firecracker|kernel|rootfs)/m, "nothing built on it");
  assert.ok(!existsSync(join(build, "axis-linux-x86_64")), "nothing unpacked");

  writeFileSync(join(fake, "axis-linux-x86_64.tar.gz.sha256"), `${"0".repeat(64)}  axis-linux-x86_64.tar.gz\n`);
  r = run(["--microvm"]);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /no AXIS nightly of [0-9a-f]{40} that matches its sha256/);
  assert.doesNotMatch(r.log, /^(firecracker|kernel|rootfs)/m, "nothing built on it");
  assert.ok(!existsSync(join(build, "axis-linux-x86_64")), "nothing unpacked");

  for (const f of ["THIRD_PARTY_NOTICES.md", "LICENSE"]) {
    rmSync(join(fake, "axis-linux-x86_64", f));
    r = run(["--microvm"], { AXIS_NIGHTLY_SHA256: axisNightly(fake) });
    assert.equal(r.status, 1, f);
    assert.match(r.stderr, new RegExp(`AXIS's nightly of [0-9a-f]{40} has no ${f.replace(".", "\\.")}, which the release and its rootfs carry`));
    assert.doesNotMatch(r.log, /^(firecracker|kernel|rootfs)/m, `nothing built on an AXIS without its ${f}`);
  }
});

test("get-gas.sh leaves no download behind once it hands over to install.sh", { skip }, (t) => {
  const dir = scratch(t);
  const { rel } = release(dir);
  const tmp = join(dir, "tmp");
  mkdirSync(tmp);
  const r = spawnSync("/bin/bash", [GET, "--from", rel, "--version", "v0.1.0", "--dir", join(dir, "out")], {
    encoding: "utf8", env: { ...process.env, TMPDIR: tmp },
  });
  assert.equal(r.status, 0, r.stderr);
  assert.ok(existsSync(join(dir, "out", "ran")), "install.sh ran");
  assert.deepEqual(readdirSync(tmp), [], "the archive and SHA256SUMS are gone");
});

test("build_release.sh builds the helper into the target/ pack_release.sh packs, whatever CARGO_TARGET_DIR the caller set", { skip }, (t) => {
  const { root, bin, run } = buildTree(scratch(t));
  writeFileSync(join(bin, "cargo"), '#!/usr/bin/env bash\necho "cargo $*" >> "$LOG"; exit 1\n', { mode: 0o755 });
  const git = (...args) => spawnSync("git", ["-C", root, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", ...args],
    { encoding: "utf8", env: { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null" } });
  assert.equal(git("init", "-q").status, 0);
  assert.equal(git("add", "-A").status, 0);
  assert.equal(git("commit", "-qm", "tree").status, 0);
  const r = run(["v0.1.0", join(root, "..", "out")], { CARGO_TARGET_DIR: "/elsewhere" });
  const cargo = r.log.split("\n").find((l) => l.startsWith("cargo build "));
  assert.ok(cargo, r.log + r.stderr);
  assert.match(cargo, new RegExp(` --target-dir ${join(root, "stack", "isolation_sandbox", "target")} `));
});

test("an installed rootfs is kept only while its own bytes are the release's", { skip }, (t) => {
  const dir = scratch(t);
  const out = join(dir, "microvm");
  const pre = join(dir, "prebuilt");
  mkdirSync(out);
  mkdirSync(join(pre, "microvm"), { recursive: true });
  writeFileSync(join(pre, "microvm", "rootfs.ext4"), "release");
  assert.equal(bash('cd "$1" && sha256sum rootfs.ext4 > rootfs.ext4.sha256', [join(pre, "microvm")]).status, 0);
  const kept = () => bash('. "$1" && rootfs_reusable "$2" "$3"', [PREBUILT, out, pre]).status === 0;

  assert.ok(!kept(), "none installed");
  copyFileSync(join(pre, "microvm", "rootfs.ext4"), join(out, "rootfs.ext4"));
  assert.ok(kept(), "the release's");
  writeFileSync(join(out, "rootfs.ext4"), "changed");
  copyFileSync(join(pre, "microvm", "rootfs.ext4.sha256"), join(out, "rootfs.ext4.sha256"));
  assert.ok(!kept(), "changed, beside an unchanged rootfs.ext4.sha256");
});

test("run_vm_gateway.sh refuses a shell that sourced another tree's env.sh, before it checks or starts anything", { skip }, (t) => {
  const dir = scratch(t);
  const halo = join(dir, "stack", "platforms", "halo");
  mkdirSync(halo, { recursive: true });
  copyFileSync(join(HALO, "run_vm_gateway.sh"), join(halo, "run_vm_gateway.sh"));
  const run = (env) => spawnSync("/bin/bash", [join(halo, "run_vm_gateway.sh")], { encoding: "utf8", env: { ...process.env, ...env } });

  let r = run({ GAS_PREBUILT: "/another/release/prebuilt" });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /GAS_PREBUILT is \/another\/release\/prebuilt, not this tree's \(none\)/, "a clone");
  mkdirSync(join(dir, "prebuilt"));
  for (const other of ["/another/release/prebuilt", ""]) {
    r = run({ GAS_PREBUILT: other });
    assert.equal(r.status, 2);
    assert.match(r.stderr, new RegExp(`not this tree's \\(${join(dir, "prebuilt")}\\)`), other || "env.sh not sourced");
  }
  r = run({ GAS_PREBUILT: join(dir, "prebuilt"), PATH: "/usr/bin:/bin" });
  assert.doesNotMatch(r.stderr, /not this tree's/, "this tree's own");

  // env.sh sourced through a symlink to the tree, the script run by its real path.
  copyFileSync(join(HALO, "env.sh"), join(halo, "env.sh"));
  copyFileSync(join(HALO, "versions.env"), join(halo, "versions.env"));
  const link = join(scratch(t), "link");
  symlinkSync(dir, link);
  r = bash('. "$1" >/dev/null 2>&1; PATH=/usr/bin:/bin bash "$2"', [join(link, "stack", "platforms", "halo", "env.sh"), join(halo, "run_vm_gateway.sh")],
    { HOME: dir, NVM_DIR: join(dir, "no-nvm"), HALO_TOOLS: join(dir, "tools") });
  assert.doesNotMatch(r.stderr, /not this tree's/, "the same tree by another path");
});

test("versions.env pins the sha256 of AXIS's nightly of AXIS_REF", { skip }, () => {
  const r = bash('. "$1" && printf "%s %s" "$AXIS_REF" "$AXIS_NIGHTLY_SHA256"', [join(HALO, "versions.env")], { AXIS_REF: "", AXIS_NIGHTLY_SHA256: "" });
  assert.match(r.stdout, /^[0-9a-f]{40} [0-9a-f]{64}$/);
});

const e2fs = bash("command -v debugfs && command -v mkfs.ext4").status === 0 ? skip : "needs debugfs and mkfs.ext4 (e2fsprogs)";

function stanza(pkg, version, { source, status = "install ok installed" } = {}) {
  return [`Package: ${pkg}`, `Status: ${status}`, "Architecture: amd64", ...(source ? [`Source: ${source}`] : []),
    `Version: ${version}`, "Description: x", " more description", ""].join("\n");
}

// An ext4 image of <files> ({ path: content, or { link: target } }), as
// mkfs.ext4 -d makes it without root.
function image(dir, files) {
  const tree = join(dir, "tree");
  for (const [p, v] of Object.entries(files)) {
    mkdirSync(join(tree, p, ".."), { recursive: true });
    if (typeof v === "string") writeFileSync(join(tree, p), v);
    else symlinkSync(v.link, join(tree, p));
  }
  const img = join(dir, "rootfs.ext4");
  const r = bash('truncate -s 8M "$1" && mkfs.ext4 -q -F -d "$2" "$1"', [img, tree]);
  assert.equal(r.status, 0, r.stderr);
  return img;
}

const rootfsPackages = (img, out) => bash('. "$1" && rootfs_packages "$2" "$3"', [PREBUILT, img, out]);

test("rootfs_packages lists every unpacked package with its source, and copies each copyright file, followed through symlinks in the image", { skip: e2fs }, (t) => {
  const dir = scratch(t);
  const status = [
    stanza("bash", "5.2.21-2ubuntu4"),
    stanza("libssl3t64", "3.0.13-0ubuntu3.18", { source: "openssl" }),
    stanza("openssl", "3.0.13-0ubuntu3.18"),
    stanza("util-linux", "1:2.39.3-9ubuntu6.7", { source: "util-linux (2.39.3-9ubuntu6.7)" }),
    stanza("gcc-14-base", "14.2.0-4ubuntu2"),
    stanza("libstdc++6", "14.2.0-4ubuntu2", { source: "gcc-14" }),
    stanza("libabs1", "1.0", { status: "install ok unpacked" }),
    stanza("longlink", "1.0"),
    stanza("escape", "1.0"),
    stanza("gone", "1.0", { status: "deinstall ok config-files" }),
  ].join("\n");
  const doc = "usr/share/doc";
  const img = image(dir, {
    "var/lib/dpkg/status": status,
    "usr/lib/os-release": 'ID=ubuntu\nVERSION_ID="24.04"\n',
    "etc/os-release": { link: "../usr/lib/os-release" },
    "etc/image-only": "the image's own file\n",
    [`${doc}/bash/copyright`]: "bash: GPL-3+\n",
    [`${doc}/libssl3t64/copyright`]: "openssl: Apache-2.0\n",
    [`${doc}/openssl/copyright`]: { link: "../libssl3t64/copyright" },
    [`${doc}/util-linux/copyright`]: "util-linux: GPL-2+\n",
    [`${doc}/gcc-14-base/copyright`]: "gcc: GPL-3+ with the runtime exception\n",
    [`${doc}/libstdc++6`]: { link: "gcc-14-base" },
    [`${doc}/libabs1`]: { link: "/usr/share/doc/bash" },
    [`${doc}/longlink/copyright`]: { link: `/usr/share/doc/${"../doc/".repeat(12)}util-linux/copyright` },
    [`${doc}/escape/copyright`]: { link: "/etc/image-only" },
  });
  const out = join(dir, "out");
  const r = rootfsPackages(img, out);
  assert.equal(r.status, 0, r.stdout + r.stderr);

  assert.equal(readFileSync(join(out, "packages.tsv"), "utf8"), [
    "package\tversion\tarchitecture\tsource\tsource_version",
    "bash\t5.2.21-2ubuntu4\tamd64\tbash\t5.2.21-2ubuntu4",
    "escape\t1.0\tamd64\tescape\t1.0",
    "gcc-14-base\t14.2.0-4ubuntu2\tamd64\tgcc-14-base\t14.2.0-4ubuntu2",
    "libabs1\t1.0\tamd64\tlibabs1\t1.0",
    "libssl3t64\t3.0.13-0ubuntu3.18\tamd64\topenssl\t3.0.13-0ubuntu3.18",
    "libstdc++6\t14.2.0-4ubuntu2\tamd64\tgcc-14\t14.2.0-4ubuntu2",
    "longlink\t1.0\tamd64\tlonglink\t1.0",
    "openssl\t3.0.13-0ubuntu3.18\tamd64\topenssl\t3.0.13-0ubuntu3.18",
    "util-linux\t1:2.39.3-9ubuntu6.7\tamd64\tutil-linux\t2.39.3-9ubuntu6.7",
    "",
  ].join("\n"), "unpacked counts, config-files does not; Source: with and without its own version");
  assert.equal(readFileSync(join(out, "var", "lib", "dpkg", "status"), "utf8"), status);
  assert.equal(readFileSync(join(out, "etc", "os-release"), "utf8"), 'ID=ubuntu\nVERSION_ID="24.04"\n');
  const copyright = (p) => readFileSync(join(out, doc, p, "copyright"), "utf8");
  assert.equal(copyright("openssl"), "openssl: Apache-2.0\n", "a symlinked copyright file");
  assert.equal(copyright("libstdc++6"), "gcc: GPL-3+ with the runtime exception\n", "a symlinked doc directory");
  assert.equal(copyright("libabs1"), "bash: GPL-3+\n", "an absolute symlink");
  assert.equal(copyright("longlink"), "util-linux: GPL-2+\n", "a symlink too long to be a fast one");
  assert.equal(copyright("escape"), "the image's own file\n", "an absolute target is the image's, not the host's");
  assert.ok(!existsSync(join(out, doc, "gone")));
  assert.equal(bash('find "$1" -type l | wc -l', [out]).stdout.trim(), "0", "every copy is a regular file");
  assert.equal(bash('find "$1" -type f ! -perm 0644 | wc -l', [out]).stdout.trim(), "0");
});

test("rootfs_packages refuses an image with a package it has no copyright file for, or no dpkg status", { skip: e2fs }, (t) => {
  const dir = scratch(t);
  const doc = "usr/share/doc";
  const img = image(dir, {
    "var/lib/dpkg/status": [stanza("bash", "5.2"), stanza("nodoc", "1.0"), stanza("loop", "1.0"), stanza("dangling", "1.0"),
      stanza("isdir", "1.0")].join("\n"),
    "etc/os-release": "ID=ubuntu\n",
    [`${doc}/bash/copyright`]: "bash\n",
    [`${doc}/loop/copyright`]: { link: "copyright" },
    [`${doc}/dangling`]: { link: "nowhere" },
    [`${doc}/isdir/copyright/x`]: "a directory, not a file\n",
  });
  let r = rootfsPackages(img, join(dir, "out"));
  assert.equal(r.status, 2);
  assert.match(r.stdout, /has no copyright file for dangling isdir loop nodoc$/m, "each, not only the first");

  const bare = join(dir, "bare");
  mkdirSync(bare);
  r = rootfsPackages(image(bare, { "etc/os-release": "ID=ubuntu\n" }), join(bare, "out"));
  assert.equal(r.status, 2);
  assert.match(r.stdout, /has no \/var\/lib\/dpkg\/status/);
});

test("guest_sources names the kernel's pinned source and each Ubuntu source package once, at its Launchpad page", { skip }, (t) => {
  const dir = scratch(t);
  writeFileSync(join(dir, "packages.tsv"), [
    "package\tversion\tarchitecture\tsource\tsource_version",
    "git\t1:2.43.0-1ubuntu7.5\tamd64\tgit\t1:2.43.0-1ubuntu7.5",
    "git-man\t1:2.43.0-1ubuntu7.5\tall\tgit\t1:2.43.0-1ubuntu7.5",
    "libssl3t64\t3.0.13-0ubuntu3.18\tamd64\topenssl\t3.0.13-0ubuntu3.18",
    "",
  ].join("\n"));
  const r = bash('. "$1" && . "$2" && guest_sources "$3"', [join(HALO, "versions.env"), PREBUILT, dir]);
  assert.equal(r.status, 0, r.stderr);
  const env = bash('. "$1" && printf "%s %s" "$GUEST_KERNEL_TAG" "$GUEST_KERNEL_SOURCE_SHA256"', [join(HALO, "versions.env")]).stdout.split(" ");
  assert.match(env[1], /^[0-9a-f]{64}$/);
  assert.ok(r.stdout.includes(`Tag:     ${env[0]} of https://github.com/amazonlinux/linux`));
  assert.ok(r.stdout.includes(`Source:  linux-${env[0]}.tar.gz,`));
  assert.ok(r.stdout.includes(`sha256:  ${env[1]}`));
  assert.ok(r.stdout.includes("  git 1:2.43.0-1ubuntu7.5 https://launchpad.net/ubuntu/+source/git/1:2.43.0-1ubuntu7.5\n    git git-man\n"),
    "one line per source, the epoch kept, its binaries under it");
  assert.ok(r.stdout.includes("  openssl 3.0.13-0ubuntu3.18 https://launchpad.net/ubuntu/+source/openssl/3.0.13-0ubuntu3.18\n    libssl3t64\n"));
  assert.doesNotMatch(r.stdout, /offer|years|will give/i, "facts only: no commitment");
});

// A committed tree with pack_release.sh and what it sources (crate_licenses.sh
// a stand-in), the files it packs, and a rootfs.ext4 of <doc> in
// /usr/share/doc/axis/. Returns a runner for its pack_release.sh.
function packTree(dir) {
  const root = join(dir, "tree");
  const halo = join(root, "stack", "platforms", "halo");
  const sbx = join(root, "stack", "isolation_sandbox");
  for (const d of [halo, join(sbx, "guest"), join(sbx, "crates", "x"), join(sbx, "target", "release")]) mkdirSync(d, { recursive: true });
  for (const f of ["pack_release.sh", "versions.env", "prebuilt.sh"]) copyFileSync(join(HALO, f), join(halo, f));
  writeFileSync(join(halo, "crate_licenses.sh"), 'mkdir -p "$1"\n');
  writeFileSync(join(sbx, "Cargo.lock"), "lock\n");
  writeFileSync(join(sbx, "guest", "Containerfile"), "FROM x\n");
  writeFileSync(join(sbx, "crates", "x", "lib.rs"), "\n");
  writeFileSync(join(root, ".gitignore"), "target/\n");
  const git = (...args) => spawnSync("git", ["-C", root, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", ...args],
    { encoding: "utf8", env: { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null" } });
  assert.equal(git("init", "-q").status, 0);
  assert.equal(git("add", "-A").status, 0);
  assert.equal(git("commit", "-qm", "tree").status, 0);
  for (const f of ["sandbox-helper", "axis-channel", "libaxis_channel.so"]) writeFileSync(join(sbx, "target", "release", f), `${f}\n`);

  const [fc, tag] = bash('. "$1" && printf "%s %s" "$FC_VERSION" "$GUEST_KERNEL_TAG"', [join(HALO, "versions.env")]).stdout.split(" ");
  const vm = join(dir, "microvm");
  const rel = join(vm, `release-${fc}-x86_64`);
  mkdirSync(rel, { recursive: true });
  writeFileSync(join(vm, "firecracker"), `#!/bin/sh\necho "Firecracker ${fc}"\n`, { mode: 0o755 });
  copyFileSync(join(vm, "firecracker"), join(rel, `firecracker-${fc}-x86_64`));
  for (const f of ["LICENSE", "NOTICE", "THIRD-PARTY"]) writeFileSync(join(rel, f), `firecracker ${f}\n`);
  assert.equal(bash(`cd "$1" && sha256sum firecracker-${fc}-x86_64 LICENSE NOTICE THIRD-PARTY | sed 's|  |  ./|' > SHA256SUMS`, [rel]).status, 0);
  writeFileSync(join(vm, "vmlinux"), "kernel\n");
  writeFileSync(join(vm, "vmlinux.config"), "CONFIG_SECURITY_LANDLOCK=y\n");
  writeFileSync(join(vm, "vmlinux.tag"), `${tag}\n`);

  const axis = join(dir, "axis");
  mkdirSync(axis);
  for (const f of ["axis", "axisd", "axis-seccomp-launcher", "axis-netns-helper"]) writeFileSync(join(axis, f), `#!/bin/sh\n# ${f}\n`, { mode: 0o755 });
  writeFileSync(join(axis, "LICENSE"), "Apache-2.0\n");
  writeFileSync(join(axis, "THIRD_PARTY_NOTICES.md"), "# AXIS third-party notices\n");

  let n = 0;
  const rootfs = (doc) => {
    const img = image(join(dir, `img${n++}`), {
      "var/lib/dpkg/status": stanza("bash", "5.2"),
      "etc/os-release": "ID=ubuntu\n",
      "usr/share/doc/bash/copyright": "bash: GPL-3+\n",
      ...Object.fromEntries(Object.entries(doc).map(([f, v]) => [`usr/share/doc/axis/${f}`, v])),
    });
    copyFileSync(img, join(vm, "rootfs.ext4"));
    assert.equal(bash('cd "$1" && sha256sum rootfs.ext4 > rootfs.ext4.sha256', [vm]).status, 0);
  };
  const out = join(dir, "out");
  const pack = () => spawnSync("/bin/bash", [join(halo, "pack_release.sh"), "v0.1.0", axis, vm, out], { encoding: "utf8" });
  return { axis, out, rootfs, pack };
}

const packs = e2fs !== skip ? e2fs : bash("command -v jq").status === 0 ? skip : "needs jq";

test("pack_release.sh packs AXIS's LICENSE and THIRD_PARTY_NOTICES.md, and refuses an AXIS or a rootfs.ext4 without them", { skip: packs }, (t) => {
  const dir = scratch(t);
  const { axis, out, rootfs, pack } = packTree(dir);
  const legal = { LICENSE: readFileSync(join(axis, "LICENSE"), "utf8"), "THIRD_PARTY_NOTICES.md": readFileSync(join(axis, "THIRD_PARTY_NOTICES.md"), "utf8") };
  const tgz = join(out, "gas-v0.1.0-linux-x86_64.tar.gz");

  rootfs(legal);
  let r = pack();
  assert.equal(r.status, 0, r.stderr);
  for (const [f, text] of Object.entries(legal)) {
    const got = bash('tar -xOzf "$1" "gas-v0.1.0/prebuilt/axis/$2"', [tgz, f]);
    assert.equal(got.status, 0, got.stderr);
    assert.equal(got.stdout, text, `prebuilt/axis/${f}`);
    assert.match(bash('tar -xOzf "$1" gas-v0.1.0/prebuilt/SHA256SUMS', [tgz]).stdout, new RegExp(`  prebuilt/axis/${f.replace(".", "\\.")}$`, "m"));
  }
  rmSync(out, { recursive: true });

  const refused = (why) => {
    r = pack();
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, why);
    assert.ok(!existsSync(tgz), "nothing packed");
  };
  rootfs({ LICENSE: legal.LICENSE });
  refused(/rootfs\.ext4 does not carry \S+\/THIRD_PARTY_NOTICES\.md as \/usr\/share\/doc\/axis\/THIRD_PARTY_NOTICES\.md/);
  rootfs({ ...legal, "THIRD_PARTY_NOTICES.md": "# another AXIS's notices\n" });
  refused(/rootfs\.ext4 does not carry \S+\/THIRD_PARTY_NOTICES\.md/);
  rootfs({ "THIRD_PARTY_NOTICES.md": legal["THIRD_PARTY_NOTICES.md"] });
  refused(/rootfs\.ext4 does not carry \S+\/LICENSE as \/usr\/share\/doc\/axis\/LICENSE/);

  rootfs(legal);
  rmSync(join(axis, "THIRD_PARTY_NOTICES.md"));
  refused(/missing \S+\/THIRD_PARTY_NOTICES\.md: the archive carries AXIS's licence and third-party notices/);
});

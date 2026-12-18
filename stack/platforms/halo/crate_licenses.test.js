// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// crate_licenses.sh, with a cargo that prints canned metadata and a registry
// cache of hand-made archives: it copies the legal files of the crates
// sandbox-helper, axis-channel and sandbox-runner link, and no dev-only,
// build-only or workspace crate; refuses an archive that is not Cargo.lock's,
// a crate with no licence text and none pinned, and a git or path dependency;
// and fetches a pinned text only when it is the pinned one.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const HALO = fileURLToPath(new URL(".", import.meta.url));
const skip = process.platform === "win32" ? "a Linux release" : false;
const REGISTRY = "registry+https://github.com/rust-lang/crates.io-index";

function scratch(t) {
  const dir = mkdtempSync(join(tmpdir(), "gas-crates-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

const sha256 = (path) => createHash("sha256").update(readFileSync(path)).digest("hex");

// Workspace members, and the crates with their archive files. devonly,
// devtrans and buildonly have no archive: copying them would fail the run.
const MEMBERS = ["sandbox-helper", "axis-channel", "sandbox-runner", "sandbox-protocol"];
const CRATES = {
  alpha: { version: "1.0.0", license: "MIT OR Apache-2.0", files: { "LICENSE-MIT": "alpha mit\n", "LICENSE-APACHE": "alpha apache\n", "licenses/BSD": "alpha bsd\n", "README.md": "x\n", "src/LICENSE": "not top-level\n" } },
  beta: { version: "0.2.0", license_file: "COPYING", files: { COPYING: "beta copying\n", "Cargo.toml": "[package]\n" } },
  gamma: { version: "3.0.0", license: "Unlicense", files: { UNLICENSE: "gamma\n", "notice.txt": "gamma notice\n" } },
  both: { version: "1.0.0", license: "MIT", files: { LICENSE: "both\n" } },
  devonly: { version: "1.0.0", license: "MIT" },
  devtrans: { version: "1.0.0", license: "MIT" },
  buildonly: { version: "1.0.0", license: "MIT" },
};
// from -> [to, kinds]; null is a normal dependency.
const EDGES = {
  "sandbox-helper": [["alpha", [null]], ["sandbox-protocol", [null]], ["devonly", ["dev"]]],
  "axis-channel": [["both", ["dev", null]]],
  "sandbox-runner": [["buildonly", ["build"]], ["sandbox-protocol", [null]]],
  "sandbox-protocol": [["gamma", [null]]],
  alpha: [["beta", [null]]],
  devonly: [["devtrans", [null]]],
};

const id = (name) => MEMBERS.includes(name) ? `path+file:///w/crates/${name}#0.1.0` : `${REGISTRY}#${name}@${CRATES[name].version}`;

function metadata(extra = []) {
  const packages = [
    ...MEMBERS.map((name) => ({ name, version: "0.1.0", id: id(name), source: null, license: "MIT", license_file: null })),
    ...Object.entries(CRATES).map(([name, c]) => ({ name, version: c.version, id: id(name), source: REGISTRY, license: c.license ?? null, license_file: c.license_file ?? null })),
    ...extra.map((p) => p.package),
  ];
  const nodes = packages.map((p) => ({
    id: p.id,
    deps: (EDGES[p.name] ?? []).map(([to, kinds]) => ({ name: to, pkg: id(to), dep_kinds: kinds.map((kind) => ({ kind, target: null })) })),
  }));
  for (const p of extra) nodes.find((n) => n.id === id(p.from)).deps.push({ name: p.package.name, pkg: p.package.id, dep_kinds: [{ kind: null, target: null }] });
  return { packages, workspace_members: MEMBERS.map(id), resolve: { nodes, root: null } };
}

function crate(dir, name, files) {
  const c = CRATES[name];
  const src = join(dir, "src", `${name}-${c.version}`);
  for (const [f, body] of Object.entries(files)) {
    mkdirSync(dirname(join(src, f)), { recursive: true });
    writeFileSync(join(src, f), body);
  }
  const archive = join(dir, "cargo", "registry", "cache", "index.crates.io-0000000000000000", `${name}-${c.version}.crate`);
  mkdirSync(dirname(archive), { recursive: true });
  const r = spawnSync("tar", ["-C", join(dir, "src"), "--sort=name", "-czf", archive, `${name}-${c.version}`], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  rmSync(src, { recursive: true });
  return archive;
}

// A tree with the script and a Cargo.lock naming every archive's checksum, a
// cargo that logs its arguments and prints $META, and a curl that serves
// $UPSTREAM/<file name>.
function tree(dir, { script = (s) => s, extra = [] } = {}) {
  const halo = join(dir, "tree", "stack", "platforms", "halo");
  const sbx = join(dir, "tree", "stack", "isolation_sandbox");
  mkdirSync(halo, { recursive: true });
  mkdirSync(sbx, { recursive: true });
  writeFileSync(join(halo, "crate_licenses.sh"), script(readFileSync(join(HALO, "crate_licenses.sh"), "utf8")));
  writeFileSync(join(sbx, "Cargo.toml"), "[workspace]\n");
  const archives = {};
  for (const [name, c] of Object.entries(CRATES)) if (c.files) archives[name] = crate(dir, name, c.files);
  const lock = () => {
    let s = "version = 4\n";
    for (const name of MEMBERS) s += `\n[[package]]\nname = "${name}"\nversion = "0.1.0"\n`;
    for (const [name, c] of Object.entries(CRATES)) {
      s += `\n[[package]]\nname = "${name}"\nversion = "${c.version}"\nsource = "${REGISTRY}"\n`;
      if (archives[name]) s += `checksum = "${sha256(archives[name])}"\n`;
    }
    writeFileSync(join(sbx, "Cargo.lock"), s);
  };
  lock();
  const bin = join(dir, "bin");
  mkdirSync(bin);
  writeFileSync(join(bin, "cargo"), '#!/usr/bin/env bash\necho "cargo $*" >> "$LOG"\n[ "$1" = metadata ] && cat "$META"\nexit 0\n', { mode: 0o755 });
  writeFileSync(join(bin, "curl"), `#!/usr/bin/env bash
echo "curl $*" >> "$LOG"
while [ $# -gt 0 ]; do case "$1" in -o) o="$2"; shift ;; -*) ;; *) u="$1" ;; esac; shift; done
cp "$UPSTREAM/\${u##*/}" "$o" 2>/dev/null || exit 22
`, { mode: 0o755 });
  const upstream = join(dir, "upstream");
  mkdirSync(upstream);
  const meta = join(dir, "metadata.json");
  writeFileSync(meta, JSON.stringify(metadata(extra)));
  const log = join(dir, "log");
  const run = (out) => {
    rmSync(log, { force: true });
    const r = spawnSync("/bin/bash", [join(halo, "crate_licenses.sh"), out], {
      encoding: "utf8",
      env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, HOME: dir, CARGO_HOME: join(dir, "cargo"), META: meta, LOG: log, UPSTREAM: upstream },
    });
    return { ...r, log: existsSync(log) ? readFileSync(log, "utf8") : "" };
  };
  return { run, archives, lock, upstream };
}

function files(dir) {
  return readdirSync(dir, { recursive: true }).sort().map((f) => {
    const st = statSync(join(dir, f));
    return `${(st.mode & 0o777).toString(8)} ${f}${st.isFile() ? ` ${readFileSync(join(dir, f), "utf8")}` : ""}`;
  });
}

test("crate_licenses.sh copies the top-level legal files of the crates the three binaries link, and no dev, build or workspace crate", { skip }, (t) => {
  const dir = scratch(t);
  const { run } = tree(dir);
  const out = join(dir, "out", "crates");
  const r = run(out);
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.log, /^cargo fetch --locked --manifest-path \S+\/stack\/isolation_sandbox\/Cargo\.toml$/m);
  assert.match(r.log, /^cargo metadata --locked --format-version 1 --filter-platform x86_64-unknown-linux-gnu --manifest-path \S+\/stack\/isolation_sandbox\/Cargo\.toml$/m);

  const index = readFileSync(join(out, "CRATES"), "utf8").split("\n");
  assert.match(index[0], /sandbox-helper, axis-channel and sandbox-runner/);
  assert.deepEqual(index.slice(1), [
    "name\tversion\tlicense\tfiles",
    "alpha\t1.0.0\tMIT OR Apache-2.0\tLICENSE-APACHE LICENSE-MIT licenses/BSD",
    "beta\t0.2.0\tlicense-file COPYING\tCOPYING",
    "both\t1.0.0\tMIT\tLICENSE",
    "gamma\t3.0.0\tUnlicense\tUNLICENSE notice.txt",
    "",
  ], "a dev edge beside a normal one still counts; a workspace crate between is followed, not listed");
  assert.deepEqual(readdirSync(out).sort(), ["CRATES", "alpha-1.0.0", "beta-0.2.0", "both-1.0.0", "gamma-3.0.0"]);
  assert.deepEqual(files(join(out, "alpha-1.0.0")), ["644 LICENSE-APACHE alpha apache\n", "644 LICENSE-MIT alpha mit\n", "755 licenses", "644 licenses/BSD alpha bsd\n"]);
  assert.equal((statSync(out).mode & 0o777).toString(8), "755");

  const again = join(dir, "again");
  mkdirSync(again);
  assert.equal(run(again).status, 0, "an empty dir");
  assert.deepEqual(files(again), files(out), "the same bytes and modes every run");

  const r2 = run(out);
  assert.equal(r2.status, 2);
  assert.match(r2.stderr, /is not empty/);
});

test("crate_licenses.sh refuses an archive that is not the one Cargo.lock names, one Cargo.lock has no checksum for, and a missing one", { skip }, (t) => {
  const dir = scratch(t);
  const { run, archives } = tree(dir);
  const lockfile = join(dir, "tree", "stack", "isolation_sandbox", "Cargo.lock");
  const locked = readFileSync(lockfile, "utf8");
  writeFileSync(lockfile, locked.replace(`checksum = "${sha256(archives.gamma)}"\n`, ""));
  let r = run(join(dir, "out"));
  assert.equal(r.status, 2);
  assert.match(r.stderr, /Cargo\.lock has no checksum for gamma-3\.0\.0/);
  writeFileSync(lockfile, locked);

  copyFileSync(archives.both, archives.alpha);
  r = run(join(dir, "out"));
  assert.equal(r.status, 2);
  assert.match(r.stderr, /alpha-1\.0\.0\.crate is not the alpha-1\.0\.0 Cargo\.lock names/);
  assert.ok(!existsSync(join(dir, "out")), "nothing written");
  assert.deepEqual(readdirSync(dir).filter((f) => f.startsWith("out")), [], "nor left half-written");

  rmSync(archives.alpha);
  r = run(join(dir, "out"));
  assert.equal(r.status, 2);
  assert.match(r.stderr, /alpha-1\.0\.0\.crate is not in .*registry\/cache/);
});

test("crate_licenses.sh refuses crates with no licence text and none pinned, naming each", { skip }, (t) => {
  const dir = scratch(t);
  const { run, archives, lock } = tree(dir);
  crate(dir, "beta", { "Cargo.toml": "[package]\n", "src/LICENSE": "nested\n" });
  crate(dir, "both", { "README.md": "x\n" });
  lock();
  assert.ok(existsSync(archives.beta));
  const r = run(join(dir, "out"));
  assert.equal(r.status, 2);
  assert.match(r.stderr, /no licence text in the archive and none pinned .*: beta-0\.2\.0 both-1\.0\.0$/m);
  assert.ok(!existsSync(join(dir, "out")));
});

test("crate_licenses.sh fetches a crate's pinned licence text only when it is the pinned one", { skip }, (t) => {
  const dir = scratch(t);
  const body = "beta upstream licence\n";
  const pin = createHash("sha256").update(body).digest("hex");
  const pinned = (sha) => (s) => s.replace("<<'EOF'\n", `<<'EOF'\nbeta-0.2.0 https://raw.githubusercontent.com/o/beta/0123abc/LICENSE-MIT ${sha}\n`);
  const { run, lock, upstream } = tree(dir, { script: pinned(pin) });
  crate(dir, "beta", { "Cargo.toml": "[package]\n" });
  lock();
  writeFileSync(join(upstream, "LICENSE-MIT"), body);

  const out = join(dir, "out");
  let r = run(out);
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.log, /^curl -fsSL https:\/\/raw\.githubusercontent\.com\/o\/beta\/0123abc\/LICENSE-MIT -o /m);
  assert.equal(r.log.match(/^curl /gm).length, 1, "only the crate without a text is fetched");
  assert.deepEqual(files(join(out, "beta-0.2.0")), [`644 LICENSE-MIT ${body}`]);
  assert.match(readFileSync(join(out, "CRATES"), "utf8"), /^beta\t0\.2\.0\tlicense-file COPYING\tLICENSE-MIT$/m);

  writeFileSync(join(upstream, "LICENSE-MIT"), "changed upstream\n");
  r = run(join(dir, "changed"));
  assert.equal(r.status, 2);
  assert.match(r.stderr, /0123abc\/LICENSE-MIT is not the file pinned for beta-0\.2\.0/);
  assert.ok(!existsSync(join(dir, "changed")));

  rmSync(join(upstream, "LICENSE-MIT"));
  r = run(join(dir, "gone"));
  assert.equal(r.status, 2);
  assert.match(r.stderr, /could not fetch https:\/\/raw\.githubusercontent\.com\/o\/beta\/0123abc\/LICENSE-MIT/);
});

test("crate_licenses.sh refuses a git or a path dependency, whose archive nothing checks", { skip }, (t) => {
  const dir = scratch(t);
  const git = { name: "fromgit", version: "0.1.0", id: "git+https://example.com/fromgit#0123abc", source: "git+https://example.com/fromgit#0123abc", license: "MIT", license_file: null };
  const path = { name: "local", version: "0.1.0", id: "path+file:///elsewhere/local#0.1.0", source: null, license: "MIT", license_file: null };
  const { run } = tree(dir, { extra: [{ from: "alpha", package: git }, { from: "sandbox-runner", package: path }] });
  const r = run(join(dir, "out"));
  assert.equal(r.status, 2);
  assert.match(r.stderr, /not from a registry \(a git or path dependency\).*fromgit-0\.1\.0 \(git\+https:\/\/example\.com\/fromgit#0123abc\)/);
  assert.match(r.stderr, /local-0\.1\.0 \(path\)/);
  assert.ok(!existsSync(join(dir, "out")));
});

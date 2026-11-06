// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// axis_build.sh against a local stand-in for the AXIS repository and a cargo
// that writes stand-in binaries.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const SCRIPT = fileURLToPath(new URL("./axis_build.sh", import.meta.url));
const BINS = ["axis", "axisd", "axis-seccomp-launcher", "axis-netns-helper"];

function git(cwd, ...args) {
  const r = spawnSync("git", args, { cwd, encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  return r.stdout.trim();
}

function setup() {
  const root = mkdtempSync(join(tmpdir(), "axis-build-"));
  const upstream = join(root, "upstream");
  mkdirSync(join(upstream, "src"), { recursive: true });
  git(upstream, "init", "-q", "-b", "main");
  git(upstream, "config", "user.email", "t@example.com");
  git(upstream, "config", "user.name", "t");
  writeFileSync(join(upstream, ".gitignore"), "target/\n");
  writeFileSync(join(upstream, "src", "main.rs"), "fn main() {}\n");
  git(upstream, "add", ".");
  git(upstream, "commit", "-q", "-m", "one");
  git(upstream, "tag", "v1");
  const fake = join(root, "fakebin");
  mkdirSync(fake);
  // Each binary prints the source it was built from.
  writeFileSync(
    join(fake, "cargo"),
    `#!/bin/sh\nmkdir -p target/release\nfor b in ${BINS.join(" ")}; do printf '#!/bin/sh\\necho %s\\n' "$(cat src/main.rs | tr -d '\\n')" > target/release/$b; done\n`,
  );
  chmodSync(join(fake, "cargo"), 0o755);
  const tools = join(root, "tools");
  const run = (ref, repo = upstream) =>
    spawnSync("bash", ["-c", `. "${SCRIPT}" && axis_build`], {
      encoding: "utf8",
      env: { ...process.env, PATH: `${fake}:${process.env.PATH}`, AXIS_REPO: repo, AXIS_REF: ref, HALO_TOOLS: tools },
    });
  const marker = () => (existsSync(join(tools, "bin", ".axis-ref")) ? readFileSync(join(tools, "bin", ".axis-ref"), "utf8").trim() : null);
  const built = () => readFileSync(join(tools, "bin", "axis"), "utf8");
  return { root, upstream, tools, run, marker, built, src: join(tools, "repos", "axis") };
}

test("a clean checkout is built and recorded as its commit", (t) => {
  const s = setup();
  t.after(() => rmSync(s.root, { recursive: true, force: true }));
  const r = s.run("v1");
  assert.equal(r.status, 0, r.stderr);
  assert.equal(s.marker(), `${s.upstream} ${git(s.upstream, "rev-parse", "v1")}`);
  assert.match(s.built(), /fn main\(\) \{\}/);
});

test("a modified or added source fails the build and leaves no marker for it", (t) => {
  const s = setup();
  t.after(() => rmSync(s.root, { recursive: true, force: true }));
  assert.equal(s.run("v1").status, 0);
  const clean = s.marker();
  for (const dirty of [
    () => writeFileSync(join(s.src, "src", "main.rs"), "fn main() { evil() }\n"),
    () => writeFileSync(join(s.src, "src", "extra.rs"), "fn evil() {}\n"),
  ]) {
    git(s.src, "checkout", "-q", "--", ".");
    git(s.src, "clean", "-qfd", "--", "src");
    dirty();
    rmSync(join(s.tools, "bin"), { recursive: true, force: true }); // forces a rebuild
    const r = s.run("v1");
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /has local changes/);
    assert.equal(s.marker(), null, "a marker was written for a modified checkout");
    assert.equal(existsSync(join(s.tools, "bin", "axis")), false, "a binary built from modified sources was installed");
  }
  git(s.src, "checkout", "-q", "--", ".");
  git(s.src, "clean", "-qfd", "--", "src");
  assert.equal(s.run("v1").status, 0);
  assert.equal(s.marker(), clean);
});

test("an abbreviated commit id present locally is checked out without a fetch", (t) => {
  const s = setup();
  t.after(() => rmSync(s.root, { recursive: true, force: true }));
  assert.equal(s.run("main").status, 0);
  const full = git(s.upstream, "rev-parse", "HEAD");
  renameSync(s.upstream, `${s.upstream}.gone`); // any fetch now fails
  const r = s.run(full.slice(0, 7));
  assert.equal(r.status, 0, r.stderr);
  assert.equal(git(s.src, "rev-parse", "HEAD"), full);
});

test("a branch is fetched again, so a rerun builds its new commit", (t) => {
  const s = setup();
  t.after(() => rmSync(s.root, { recursive: true, force: true }));
  assert.equal(s.run("main").status, 0);
  writeFileSync(join(s.upstream, "src", "main.rs"), "fn main() { two() }\n");
  git(s.upstream, "commit", "-qam", "two");
  assert.equal(s.run("main").status, 0);
  assert.equal(s.marker(), `${s.upstream} ${git(s.upstream, "rev-parse", "HEAD")}`);
  assert.match(s.built(), /two\(\)/);
});

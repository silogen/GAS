// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A DefenseClaw data directory on NFS is too slow for GAS's 2000 ms limit, so
// start_defenseclaw.sh warns about it. The warning must not become a refusal
// and must not hide the permission check's own refusal. netfs.sh decides what
// a network filesystem is. A shim for `stat -f` stands in for the filesystem,
// so these run on any host.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const HALO = fileURLToPath(new URL(".", import.meta.url));
const skip = process.platform === "win32" ? "a Linux desk" : false;

function scratch(t) {
  const dir = mkdtempSync(join(tmpdir(), "gas-netfs-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

// A stat that answers `stat -f` with FAKE_FS_TYPE (or fails when it is "fail"),
// reports FAKE_UID as the owner of anything under FAKE_OWNED, and is the real
// one otherwise, which check_perms also calls. check_perms skips directories
// root owns, so a suite run as root would otherwise get a root-owned fixture
// and never reach the refusal it tests; FAKE_UID keeps the fixture someone else's
// whoever runs it. Everything outside the fixture (/tmp, /) keeps its real owner.
function shim(dir) {
  const bin = join(dir, "bin");
  mkdirSync(bin, { recursive: true });
  const real = spawnSync("/bin/sh", ["-c", "command -v stat"], { encoding: "utf8" }).stdout.trim();
  writeFileSync(
    join(bin, "stat"),
    `#!/bin/sh
for a in "$@"; do last="$a"; done
for a in "$@"; do
  if [ "$a" = "-f" ]; then
    [ "$FAKE_FS_TYPE" = fail ] && exit 1
    echo "$FAKE_FS_TYPE"; exit 0
  fi
  if [ "$a" = "%u" ] && [ -n "$FAKE_OWNED" ]; then
    case "$last" in "$FAKE_OWNED"*) echo "\${FAKE_UID:-12345}"; exit 0 ;; esac
  fi
done
exec ${real} "$@"
`,
  );
  chmodSync(join(bin, "stat"), 0o755);
  return bin;
}

function netfsType(t, fsType, path) {
  const dir = scratch(t);
  const env = { PATH: `${shim(dir)}:/usr/bin:/bin`, FAKE_FS_TYPE: fsType, HOME: dir };
  const r = spawnSync("/bin/bash", ["-c", '. "$1" && netfs_type "$2"', "bash", join(HALO, "netfs.sh"), path ?? dir], {
    encoding: "utf8",
    env,
  });
  return { status: r.status, out: r.stdout.trim() };
}

for (const type of ["nfs", "nfs4", "cifs", "smb", "smb2"]) {
  test(`netfs_type names ${type} as a network filesystem`, { skip }, (t) => {
    assert.deepEqual(netfsType(t, type), { status: 0, out: type });
  });
}

for (const type of ["ext2/ext3", "tmpfs", "xfs", "btrfs", "overlayfs"]) {
  test(`netfs_type says nothing about ${type}`, { skip }, (t) => {
    assert.deepEqual(netfsType(t, type), { status: 1, out: "" });
  });
}

test("netfs_type reads the nearest existing parent of a directory that is not there yet", { skip }, (t) => {
  const dir = scratch(t);
  assert.deepEqual(netfsType(t, "nfs", join(dir, "not", "made", "yet")), { status: 0, out: "nfs" });
});

test("netfs_type says nothing, rather than stopping an install, when the type cannot be read", { skip }, (t) => {
  assert.deepEqual(netfsType(t, "fail"), { status: 1, out: "" });
});

function checkPerms(t, fsType, { writableParent = false, uid } = {}) {
  const dir = scratch(t);
  const parent = join(dir, "parent");
  mkdirSync(parent, { recursive: true });
  if (writableParent) chmodSync(parent, 0o777);
  const env = {
    HOME: dir,
    NVM_DIR: join(dir, "no-nvm"),
    HALO_TOOLS: join(dir, "tools"),
    DEFENSECLAW_HOME: join(parent, "dc"),
    PATH: `${shim(dir)}:/usr/bin:/bin`,
    FAKE_FS_TYPE: fsType,
    FAKE_OWNED: dir,
    ...(uid === undefined ? {} : { FAKE_UID: String(uid) }),
    TMPDIR: "",
  };
  return spawnSync("/bin/bash", [join(HALO, "start_defenseclaw.sh"), "--check-perms"], { encoding: "utf8", env, timeout: 30000 });
}

test("start_defenseclaw.sh --check-perms warns about an NFS data directory and still passes", { skip }, (t) => {
  const r = checkPerms(t, "nfs");
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stderr, /warning: DEFENSECLAW_HOME .* is on a network filesystem \(nfs\)/);
  assert.match(r.stderr, /\/var\/tmp\/\$USER-defenseclaw/);
});

test("start_defenseclaw.sh --check-perms stays quiet for a local data directory", { skip }, (t) => {
  const r = checkPerms(t, "ext2/ext3");
  assert.equal(r.status, 0, r.stderr);
  assert.doesNotMatch(r.stderr, /network filesystem/);
});

test("start_defenseclaw.sh --check-perms lets a writable parent that root owns through, as it says it does", { skip }, (t) => {
  const r = checkPerms(t, "ext2/ext3", { writableParent: true, uid: 0 });
  assert.equal(r.status, 0, r.stderr);
});

test("start_defenseclaw.sh --check-perms still refuses a writable parent, on NFS or not, and says only that", { skip }, (t) => {
  for (const type of ["nfs", "ext2/ext3"]) {
    const r = checkPerms(t, type, { writableParent: true });
    assert.equal(r.status, 2, `${type}: ${r.stderr}`);
    assert.match(r.stderr, /not group\/other-writable/, type);
    assert.doesNotMatch(r.stderr, /network filesystem/, `${type}: the refusal comes first`);
  }
});

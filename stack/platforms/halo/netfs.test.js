// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A DefenseClaw data directory on NFS is too slow for GAS's 2000 ms limit, so
// start_defenseclaw.sh warns about it. The warning must not become a refusal
// and must not hide the permission check's own refusal. netfs.sh decides what
// a network filesystem is. A shim for `stat -f` stands in for the filesystem,
// so these run on any host.

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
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

// A parent mode of 0o777 is writable without the sticky bit, 0o1777 is /tmp's.
// uid is who the shim says owns the fixture; makeHome creates DEFENSECLAW_HOME.
function checkPerms(t, fsType, { parentMode, uid, makeHome = false } = {}) {
  const dir = scratch(t);
  const parent = join(dir, "parent");
  mkdirSync(parent, { recursive: true });
  if (parentMode !== undefined) chmodSync(parent, parentMode);
  if (makeHome) mkdirSync(join(parent, "dc"), { mode: 0o700 });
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

test("start_defenseclaw.sh --check-perms lets a writable parent through when root owns it and it is sticky, as /var/tmp is", { skip }, (t) => {
  const r = checkPerms(t, "ext2/ext3", { parentMode: 0o1777, uid: 0 });
  assert.equal(r.status, 0, r.stderr);
});

test("start_defenseclaw.sh --check-perms refuses a writable parent that root owns without the sticky bit, as DefenseClaw does", { skip }, (t) => {
  const r = checkPerms(t, "ext2/ext3", { parentMode: 0o777, uid: 0 });
  assert.equal(r.status, 2, r.stderr);
  assert.match(r.stderr, /sticky bit/);
});

test("start_defenseclaw.sh --check-perms still refuses a writable parent, on NFS or not, and says only that", { skip }, (t) => {
  for (const type of ["nfs", "ext2/ext3"]) {
    const r = checkPerms(t, type, { parentMode: 0o777 });
    assert.equal(r.status, 2, `${type}: ${r.stderr}`);
    assert.match(r.stderr, /not group\/other-writable/, type);
    assert.doesNotMatch(r.stderr, /network filesystem/, `${type}: the refusal comes first`);
  }
});

test("start_defenseclaw.sh --check-perms refuses a data directory another user made first", { skip }, (t) => {
  const r = checkPerms(t, "ext2/ext3", { uid: process.getuid() + 1, makeHome: true });
  assert.equal(r.status, 2, r.stderr);
  assert.match(r.stderr, /belongs to uid \d+, not to you/);
  assert.match(r.stderr, /mkdir -m 700/);
});

test("start_defenseclaw.sh --check-perms accepts a data directory the user owns", { skip }, (t) => {
  const r = checkPerms(t, "ext2/ext3", { uid: process.getuid(), makeHome: true });
  assert.equal(r.status, 0, r.stderr);
});

// --smoke against a gateway that is already running: a script that is named
// like it and sleeps stands in for it, and a curl that answers /health and
// nothing else (or answers every call with "allow") stands in for its API.
function smoke(t, hookReply) {
  const dir = scratch(t);
  const tools = join(dir, "tools");
  const dc = join(dir, "dc");
  mkdirSync(join(tools, "bin"), { recursive: true });
  mkdirSync(dc, { mode: 0o700 });
  const gateway = join(tools, "bin", "defenseclaw-gateway");
  writeFileSync(gateway, "#!/bin/sh\nwhile :; do sleep 1; done\n");
  chmodSync(gateway, 0o755);
  const child = spawn(gateway, [], { detached: true, stdio: "ignore" });
  t.after(() => process.kill(child.pid, "SIGKILL"));
  writeFileSync(join(dc, "gateway.pid"), `${child.pid}\n`);
  const bin = shim(dir);
  writeFileSync(
    join(bin, "curl"),
    `#!/bin/sh
case "$*" in *"/health"*) exit 0 ;; esac
${hookReply === undefined ? "exit 22" : `echo '{"raw_action":"${hookReply}"}'`}
`,
  );
  chmodSync(join(bin, "curl"), 0o755);
  const env = {
    HOME: dir,
    NVM_DIR: join(dir, "no-nvm"),
    HALO_TOOLS: tools,
    DEFENSECLAW_HOME: dc,
    PATH: `${bin}:/usr/bin:/bin`,
    FAKE_FS_TYPE: "ext2/ext3",
    FAKE_OWNED: dir,
    FAKE_UID: String(process.getuid()),
    TMPDIR: "",
  };
  return spawnSync("/bin/bash", [join(HALO, "start_defenseclaw.sh"), "--smoke"], { encoding: "utf8", env, timeout: 60000 });
}

test("start_defenseclaw.sh --smoke points at the data directory when the gateway gives no answer", { skip }, (t) => {
  const r = smoke(t);
  assert.equal(r.status, 1, r.stderr);
  assert.match(r.stderr, /DEFENSECLAW SMOKE FAILED/);
  assert.match(r.stderr, /no answer \(it timed out or was refused.*network filesystem is a common cause: see --check-perms/);
});

test("start_defenseclaw.sh --smoke leaves the hint out when every call was answered", { skip }, (t) => {
  const r = smoke(t, "allow");
  assert.equal(r.status, 1, r.stderr);
  assert.match(r.stderr, /DEFENSECLAW SMOKE FAILED/);
  assert.doesNotMatch(r.stderr, /network filesystem/);
});

// install_microvm.sh stops at its /dev/kvm and bwrap checks on a host without
// them, so the warning lives in netfs.sh and is run here with a fake docker.
function dockerWarning(t, { docker = "Docker version 27.0.0", prebuilt = "", fsType = "nfs" } = {}) {
  const dir = scratch(t);
  const bin = shim(dir);
  writeFileSync(join(bin, "docker"), `#!/bin/sh\necho '${docker}'\n`);
  chmodSync(join(bin, "docker"), 0o755);
  const env = { PATH: `${bin}:/usr/bin:/bin`, FAKE_FS_TYPE: fsType, HOME: dir, GAS_PREBUILT: prebuilt };
  const script = '. "$1" && say(){ printf "%s\\n" "$*"; } && netfs_warn_docker_mounts say "$2" "$3"';
  const r = spawnSync("/bin/bash", ["-c", script, "bash", join(HALO, "netfs.sh"), "/sandbox/dir", "/artifacts/dir"], { encoding: "utf8", env });
  return { status: r.status, out: r.stdout };
}

test("install_microvm's warning names the checkout and the artifacts directory on NFS, and what to do", { skip }, (t) => {
  const r = dockerWarning(t);
  assert.equal(r.status, 0);
  assert.match(r.out, /warning: \/sandbox\/dir is on a network filesystem \(nfs\)/);
  assert.match(r.out, /warning: \/artifacts\/dir is on a network filesystem \(nfs\)/);
  assert.match(r.out, /HALO_TOOLS \(or MICROVM_ARTIFACTS\).*run \.\/install\.sh again/);
});

test("install_microvm's warning stays quiet on local disk, with podman, and for a release", { skip }, (t) => {
  assert.equal(dockerWarning(t, { fsType: "ext2/ext3" }).out, "");
  assert.equal(dockerWarning(t, { docker: "podman version 5.0.0" }).out, "");
  assert.equal(dockerWarning(t, { prebuilt: "/some/release" }).out, "");
});

test("install_microvm.sh calls the warning after it makes the artifacts directory", { skip }, () => {
  const src = readFileSync(join(HALO, "install_microvm.sh"), "utf8");
  assert.ok(src.indexOf('mkdir -p "$OUT"') < src.indexOf('netfs_warn_docker_mounts say "$SBX" "$OUT"'));
});

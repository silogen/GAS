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
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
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
    case "$last" in "$FAKE_OWNED"*)
      # FAKE_STAT_FAIL: the lookup of the link (link) or of its target (target)
      # fails, or the target's prints nothing and succeeds (target-empty).
      isL=0; for l in "$@"; do [ "$l" = "-L" ] && isL=1; done
      [ "$FAKE_STAT_FAIL" = link ] && [ "$isL" = 0 ] && exit 1
      [ "$FAKE_STAT_FAIL" = target ] && [ "$isL" = 1 ] && exit 1
      [ "$FAKE_STAT_FAIL" = target-empty ] && [ "$isL" = 1 ] && exit 0
      # stat -L follows a symlink to its target, whose owner can differ.
      for l in "$@"; do [ "$l" = "-L" ] && [ -n "$FAKE_TARGET_UID" ] && { echo "$FAKE_TARGET_UID"; exit 0; }; done
      echo "\${FAKE_UID:-12345}"; exit 0 ;; esac
  fi
done
exec ${real} "$@"
`,
  );
  chmodSync(join(bin, "stat"), 0o755);
  // `id -u NAME` knows one user, FAKE_ID_USER, whose uid is FAKE_ID_UID; any
  // other name is not a user. `id -u` alone is the real one.
  const realId = spawnSync("/bin/sh", ["-c", "command -v id"], { encoding: "utf8" }).stdout.trim();
  writeFileSync(
    join(bin, "id"),
    `#!/bin/sh
if [ "$#" = 2 ] && [ "$1" = "-u" ]; then
  [ "$2" = "$FAKE_ID_USER" ] && { echo "$FAKE_ID_UID"; exit 0; }
  exit 1
fi
exec ${realId} "$@"
`,
  );
  chmodSync(join(bin, "id"), 0o755);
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
function checkPerms(t, fsType, { parentMode, uid, makeHome = false, owner, serviceUid, targetUid, statFail } = {}) {
  const dir = scratch(t);
  const parent = join(dir, "parent");
  mkdirSync(parent, { recursive: true });
  if (parentMode !== undefined) chmodSync(parent, parentMode);
  if (makeHome) mkdirSync(join(parent, "dc"), { mode: 0o700 });
  // targetUid: DEFENSECLAW_HOME is a symlink (uid) to a directory that uid owns.
  if (targetUid !== undefined) {
    mkdirSync(join(parent, "real"), { mode: 0o700 });
    symlinkSync(join(parent, "real"), join(parent, "dc"));
  }
  const env = {
    HOME: dir,
    NVM_DIR: join(dir, "no-nvm"),
    HALO_TOOLS: join(dir, "tools"),
    DEFENSECLAW_HOME: join(parent, "dc"),
    PATH: `${shim(dir)}:/usr/bin:/bin`,
    FAKE_FS_TYPE: fsType,
    FAKE_OWNED: dir,
    ...(uid === undefined ? {} : { FAKE_UID: String(uid) }),
    ...(targetUid === undefined ? {} : { FAKE_TARGET_UID: String(targetUid) }),
    ...(statFail === undefined ? {} : { FAKE_STAT_FAIL: statFail }),
    ...(owner === undefined ? {} : { DEFENSECLAW_OWNER: owner, FAKE_ID_USER: "gas-policy", FAKE_ID_UID: String(serviceUid) }),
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

// install_service_accounts.sh runs as root and makes the directory for the
// gas-policy service, so root is not the owner it finds. It names that user in
// DEFENSECLAW_OWNER; without it, or for another owner, the refusal stands.
test("start_defenseclaw.sh --check-perms accepts a directory owned by the service user DEFENSECLAW_OWNER names", { skip }, (t) => {
  const svc = process.getuid() + 1;
  const r = checkPerms(t, "ext2/ext3", { uid: svc, makeHome: true, owner: "gas-policy", serviceUid: svc });
  assert.equal(r.status, 0, r.stderr);
});

test("start_defenseclaw.sh --check-perms still refuses a directory that neither the user nor DEFENSECLAW_OWNER owns", { skip }, (t) => {
  const r = checkPerms(t, "ext2/ext3", { uid: process.getuid() + 1, makeHome: true, owner: "gas-policy", serviceUid: process.getuid() + 2 });
  assert.equal(r.status, 2, r.stderr);
  assert.match(r.stderr, /nor to DEFENSECLAW_OWNER=gas-policy/);
});

test("start_defenseclaw.sh --check-perms refuses, rather than skips, a DEFENSECLAW_OWNER that is not a user", { skip }, (t) => {
  const svc = process.getuid() + 1;
  const r = checkPerms(t, "ext2/ext3", { uid: svc, makeHome: true, owner: "no-such-user", serviceUid: svc });
  assert.equal(r.status, 2, r.stderr);
  assert.match(r.stderr, /nor to DEFENSECLAW_OWNER=no-such-user/);
});

// stat reports a symlink's own owner, not its target's. DEFENSECLAW_HOME may be
// a link, and DefenseClaw writes where it points.
test("start_defenseclaw.sh --check-perms refuses a symlink you made to a directory another user owns", { skip }, (t) => {
  const r = checkPerms(t, "ext2/ext3", { uid: process.getuid(), targetUid: process.getuid() + 1 });
  assert.equal(r.status, 2, r.stderr);
  assert.match(r.stderr, /the symlink is uid \d+'s, the directory it points to is uid \d+'s/);
});

test("start_defenseclaw.sh --check-perms refuses a symlink another user made to your directory", { skip }, (t) => {
  const r = checkPerms(t, "ext2/ext3", { uid: process.getuid() + 1, targetUid: process.getuid() });
  assert.equal(r.status, 2, r.stderr);
});

test("start_defenseclaw.sh --check-perms accepts a symlink to your own directory", { skip }, (t) => {
  const r = checkPerms(t, "ext2/ext3", { uid: process.getuid(), targetUid: process.getuid() });
  assert.equal(r.status, 0, r.stderr);
});

// An owner that cannot be read must not pass: an empty answer is no answer.
test("start_defenseclaw.sh --check-perms refuses a data directory whose owner it cannot read", { skip }, (t) => {
  for (const statFail of ["link", "target", "target-empty"]) {
    const r = checkPerms(t, "ext2/ext3", { uid: process.getuid(), makeHome: true, statFail });
    assert.equal(r.status, 2, `${statFail}: ${r.stderr}`);
    assert.match(r.stderr, /cannot tell who owns it/, statFail);
  }
});

test("install_service_accounts.sh names gas-policy as the owner when it writes DefenseClaw's config as root", { skip }, () => {
  const src = readFileSync(join(HALO, "install_service_accounts.sh"), "utf8");
  const call = src.slice(src.indexOf('DEFENSECLAW_HOME="$POLICY"'), src.indexOf("--write-config") + 14);
  assert.match(call, /DEFENSECLAW_OWNER=gas-policy/);
  assert.match(call, /start_defenseclaw\.sh" --write-config/);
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

// Callers show start_defenseclaw.sh's output only when it fails. A warning from
// a start that worked would be lost, so they print the warning lines themselves.
function showWarnings(output) {
  const r = spawnSync("/bin/bash", ["-c", '. "$1" && netfs_show_warnings "$2"', "bash", join(HALO, "netfs.sh"), output], { encoding: "utf8" });
  return { status: r.status, out: r.stdout, err: r.stderr };
}

test("netfs_show_warnings prints the warning lines of a start to stderr and nothing else", { skip }, () => {
  const r = showWarnings("defenseclaw started (pid 7)\nwarning: DEFENSECLAW_HOME (/h/dc) is on a network filesystem (nfs). Put it on local disk.\nDEFENSECLAW_TOKEN_FILE=/h/dc/token");
  assert.equal(r.status, 0);
  assert.equal(r.out, "");
  assert.equal(r.err, "warning: DEFENSECLAW_HOME (/h/dc) is on a network filesystem (nfs). Put it on local disk.\n");
});

test("netfs_show_warnings says nothing, and does not fail, for a start without warnings", { skip }, () => {
  assert.deepEqual(showWarnings("defenseclaw started (pid 7)\nDEFENSECLAW_TOKEN_FILE=/h/dc/token"), { status: 0, out: "", err: "" });
  assert.deepEqual(showWarnings(""), { status: 0, out: "", err: "" });
});

test("run_integration.sh, smoke.sh and install.sh --check show the warning of a start that worked", { skip }, () => {
  const root = join(HALO, "..", "..", "..");
  const run = readFileSync(join(root, "stack", "run_integration.sh"), "utf8");
  const smk = readFileSync(join(HALO, "smoke.sh"), "utf8");
  const ins = readFileSync(join(root, "install.sh"), "utf8");
  for (const [name, src, out] of [["run_integration.sh", run, "dc"], ["smoke.sh", smk, "out"]]) {
    assert.match(src, /source "\$(HERE\/platforms\/halo|HALO_DIR)\/netfs\.sh"/, `${name} sources netfs.sh`);
    const start = src.indexOf(`if ! ${out}="$(bash`);
    const shown = src.indexOf(`netfs_show_warnings "$${out}"`, start);
    assert.ok(start > 0 && shown > start, `${name} shows the warning after the start`);
    assert.ok(shown < src.indexOf("DC_STARTED=1", start), `${name} shows it on the path where the start worked`);
  }
  const check = ins.slice(ins.indexOf('start_defenseclaw.sh" --check-perms'));
  assert.match(check.slice(0, 400), /row defenseclaw ok[\s\S]*printf '  %s\\n' "\$v"/, "install.sh --check prints the warning beside ok");
});

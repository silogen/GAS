// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, linkSync, mkdirSync, readFileSync, renameSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { normalizeEgress, proposerView } from "../../../shared/catalog.js";
import { APPLY_STATUS, EFFECT_TYPE, PRECONDITION_SOURCE, canonicalDest } from "../../../shared/effect_grant.js";
import { applyFile, executeFileGrant, filePrecondition, freezeFile } from "../../../shared/effect_file.js";
import {
  FILE_APPLIER_SRC,
  FILE_APPLIER_SRC_SHA256,
  compileFileApplier,
  fileApplierApply,
  fileApplierDigest,
  fileApplierResolve,
  fileSlotOnLease,
  fileSlotsFromCatalog,
  issueFileTicket,
  startFileApplier,
} from "../../../shared/file_applier.js";

function haveCc() {
  try {
    execFileSync("cc", ["-dumpversion"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

const linux = process.platform === "linux" && haveCc();

function catalogFor(roots) {
  return {
    source: "test",
    rows: roots.map(([slot, dest_root], i) => ({
      label: `File${i}`,
      role_id: i,
      description: "Write a file.",
      envelope: "WriteCapable",
      authority_boundary: true,
      project: "local",
      approval: "require_approval",
      egress: [{ audience: "file", slot, dest_root, scopes: ["file.write"] }],
    })),
  };
}

test("catalog pins dest_root; ticket index is the slot; dest_root is not a grant field", () => {
  assert.equal(normalizeEgress([{ audience: "file", slot: "publish-files", dest_root: "/var/gas/files" }])[0].dest_root, "/var/gas/files");
  assert.throws(() => normalizeEgress([{ audience: "file", slot: "publish-files", dest_root: "relative" }]));
  assert.throws(() => normalizeEgress(["file"]));
  const slots = fileSlotsFromCatalog(catalogFor([["publish-files", "/var/gas/files"]]));
  assert.equal(slots.get("publish-files"), "/var/gas/files");
  assert.equal(
    canonicalDest({ dest: { path: "a", slot: "publish-files", dest_root: "/var/gas/files" }, effect_type: EFFECT_TYPE.fileWrite }),
    null,
  );
  const src = readFileSync(FILE_APPLIER_SRC, "utf8");
  assert.match(src, /RESOLVE_BENEATH/);
  assert.match(src, /RESOLVE_NO_SYMLINKS/);
  assert.match(src, /RESOLVE_NO_MAGICLINKS/);
  assert.match(src, /dest_root_not_allowed/);
  assert.match(src, /st_nlink/);
  assert.match(src, /catalog_id/);
  assert.match(src, /RENAME_NOREPLACE/);
  assert.match(src, /paths/);
  assert.match(src, /O_NONBLOCK/);
  assert.match(src, /S_ISREG/);
  assert.match(src, /too_large/);
  assert.match(src, /permission/);
  assert.equal(src.includes("intent") && src.includes("receipt"), true);
  assert.match(src, /journal_has_grant/);
  assert.match(src, /flock/);
  assert.match(src, /LOCK_EX/);
  assert.doesNotMatch(src, /realpath|lstat/);
  const js = readFileSync(FILE_APPLIER_SRC.replace(/\.c$/, ".js"), "utf8");
  assert.match(js, /fstack-protector-strong/);
  assert.match(js, /applier\.sock/);
  assert.throws(() =>
    fileSlotsFromCatalog(
      catalogFor([
        ["publish-files", "/var/gas/files"],
        ["other-files", "/var/gas/files/pub"],
      ]),
    ),
  );
  assert.equal(
    fileSlotOnLease([{ audience: "file", slot: "publish-files", dest_root: "/var/gas/files" }], "publish-files"),
    true,
  );
  assert.equal(
    fileSlotOnLease([{ audience: "file", slot: "publish-files", dest_root: "/var/gas/files" }], "other-files"),
    false,
  );
  const view = proposerView(catalogFor([["publish-files", "/var/gas/files"]]));
  assert.equal(JSON.stringify(view).includes("dest_root"), false);
  assert.equal(JSON.stringify(view).includes("/var/gas/files"), false);
});

test("file hop apply, CAS, catalog pin, escape, journal resolve", { skip: !linux }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "fx-hop-"));
  const destA = join(dir, "a");
  const destB = join(dir, "b");
  const outside = join(dir, "out");
  mkdirSync(destA);
  mkdirSync(destB);
  mkdirSync(outside);
  const catalog = catalogFor([
    ["publish-files", destA],
    ["other-files", destB],
  ]);
  const applier = await startFileApplier({ catalog });
  try {
    assert.equal(applier.ticketSock.startsWith(applier.runDir + "/"), true);
    assert.equal(applier.bin, join(applier.runDir, "applier"));
    const dest = { path: "out/MARKER", slot: "publish-files" };
    const frozen = freezeFile("hello-file\n");
    const pre = await filePrecondition({ ticketSock: applier.ticketSock, dest });
    assert.equal(pre.ok, true);
    assert.equal(pre.source, PRECONDITION_SOURCE.applier);
    assert.equal(pre.precondition, "0".repeat(40));

    assert.equal((await applyFile({ destRoot: destA, dest, bytes: frozen.bytes, ticketSock: applier.ticketSock })).reason, "dest_root_not_allowed");
    assert.equal(
      (await applyFile({ destination: destA, dest, bytes: frozen.bytes, ticketSock: applier.ticketSock })).reason,
      "dest_root_not_allowed",
    );

    const applied = await applyFile({
      dest,
      bytes: frozen.bytes,
      precondition: pre.precondition,
      ticketSock: applier.ticketSock,
      grant_id: "aa".repeat(32),
    });
    assert.equal(applied.ok, true);
    assert.equal(applied.status, APPLY_STATUS.applied);
    assert.equal(readFileSync(join(destA, "out", "MARKER"), "utf8"), "hello-file\n");

    const retrySame = await applyFile({
      dest,
      bytes: frozen.bytes,
      precondition: pre.precondition,
      ticketSock: applier.ticketSock,
      grant_id: "aa".repeat(32),
    });
    assert.equal(retrySame.ok, true);
    assert.equal(retrySame.status, APPLY_STATUS.applied);
    assert.equal(readFileSync(join(destA, "out", "MARKER"), "utf8"), "hello-file\n");

    const stale = await applyFile({
      dest,
      bytes: frozen.bytes,
      precondition: pre.precondition,
      ticketSock: applier.ticketSock,
      grant_id: "bb".repeat(32),
    });
    assert.equal(stale.reason, "stale");
    assert.equal(stale.status, APPLY_STATUS.stale);

    const escape = await applyFile({
      dest: { path: "../out/pwn", slot: "publish-files" },
      bytes: "x",
      ticketSock: applier.ticketSock,
    });
    assert.equal(escape.ok, false);
    assert.equal(existsSync(join(outside, "pwn")), false);

    symlinkSync(outside, join(destA, "link"));
    const viaLink = await applyFile({
      dest: { path: "link/pwn", slot: "publish-files" },
      bytes: "x",
      ticketSock: applier.ticketSock,
      grant_id: "cc".repeat(32),
    });
    assert.equal(viaLink.ok, false);
    assert.equal(existsSync(join(outside, "pwn")), false);

    const tkt = await issueFileTicket(applier.ticketSock, "publish-files");
    const cross = await fileApplierApply(applier.ticketSock, {
      ticket: tkt.ticket,
      slot: "other-files",
      path: "stolen",
      from: "0".repeat(40),
      to: frozen.hash,
      grant_id: "dd".repeat(32),
      bytes: frozen.bytes,
    });
    assert.equal(cross.ok, false);
    assert.equal(existsSync(join(destB, "stolen")), false);

    const bodyRoot = await fileApplierApply(applier.ticketSock, {
      ticket: tkt.ticket,
      path: "out/OTHER",
      from: "0".repeat(40),
      to: frozen.hash,
      grant_id: "ee".repeat(32),
      bytes: frozen.bytes,
      dest_root: destB,
    });
    assert.equal(bodyRoot.reason, "dest_root_not_allowed");

    const sneaky = await fileApplierApply(applier.ticketSock, {
      ticket: tkt.ticket,
      path: "out/OTHER",
      from: "0".repeat(40),
      to: frozen.hash,
      grant_id: "ee".repeat(32),
      bytes: frozen.bytes,
      destination: destB,
    });
    assert.equal(sneaky.reason, "dest_root_not_allowed");

    try {
      execFileSync(applier.bin, ["--dest-root", destB, "--op", "hash", "--slot", "publish-files", "--path", "x"], {
        encoding: "utf8",
      });
      assert.fail("helper accepted dest_root");
    } catch (e) {
      assert.match(String(e.stdout || e.message), /dest_root_not_allowed/);
    }

    execFileSync("mkfifo", [join(destA, "pipe")]);
    const fifo = await applyFile({
      dest: { path: "pipe", slot: "publish-files" },
      bytes: "x",
      ticketSock: applier.ticketSock,
      grant_id: "99".repeat(32),
    });
    assert.equal(fifo.ok, false);
    assert.equal(fifo.reason, "not_a_file");

    const viaFile = await applyFile({
      dest: { path: "out/MARKER/x", slot: "publish-files" },
      bytes: "x",
      ticketSock: applier.ticketSock,
      grant_id: "88".repeat(32),
    });
    assert.equal(viaFile.ok, false);
    assert.notEqual(viaFile.reason, "escape");

    writeFileSync(join(destA, "big"), Buffer.alloc(8 * 1024 * 1024 + 1));
    const big = await filePrecondition({
      ticketSock: applier.ticketSock,
      dest: { path: "big", slot: "publish-files" },
    });
    assert.equal(big.reason, "too_large");

    chmodSync(join(destA, "out", "MARKER"), 0o000);
    const denied = await filePrecondition({
      ticketSock: applier.ticketSock,
      dest: { path: "out/MARKER", slot: "publish-files" },
    });
    chmodSync(join(destA, "out", "MARKER"), 0o644);
    assert.equal(denied.reason, "permission");

    writeFileSync(join(outside, "secret"), "host-secret\n");
    linkSync(join(outside, "secret"), join(destA, "linked"));
    const linked = await applyFile({
      dest: { path: "linked", slot: "publish-files" },
      bytes: "x",
      ticketSock: applier.ticketSock,
      grant_id: "11".repeat(32),
    });
    assert.equal(linked.ok, false);
    assert.equal(linked.reason, "hardlink");
    const linkedPre = await filePrecondition({
      ticketSock: applier.ticketSock,
      dest: { path: "linked", slot: "publish-files" },
    });
    assert.equal(linkedPre.ok, false);
    assert.equal(linkedPre.reason, "hardlink");

    const same = await applyFile({
      dest,
      bytes: frozen.bytes,
      precondition: frozen.hash,
      ticketSock: applier.ticketSock,
      grant_id: "22".repeat(32),
    });
    assert.equal(same.ok, true);
    assert.equal(same.status, APPLY_STATUS.applied);

    const logPath = join(destA, ".gas-file-journal", "log");
    const log = readFileSync(logPath, "utf8");
    assert.match(log, /"kind":"intent"/);
    assert.match(log, /"kind":"receipt"/);
    assert.match(log, /"dest_root":/);
    assert.match(log, /"catalog_id":/);
    assert.equal(log.includes(destA), true);
    const intents = log.split("\n").filter((l) => l.includes('"kind":"intent"'));
    writeFileSync(logPath, intents.join("\n") + "\n");
    const lostReceipt = await applyFile({
      dest,
      bytes: frozen.bytes,
      precondition: pre.precondition,
      ticketSock: applier.ticketSock,
      grant_id: "aa".repeat(32),
    });
    assert.equal(lostReceipt.ok, true);
    assert.equal(lostReceipt.status, APPLY_STATUS.applied);
    const tkt2 = await issueFileTicket(applier.ticketSock, "publish-files");
    const resolved = await fileApplierResolve(applier.ticketSock, {
      ticket: tkt2.ticket,
      path: dest.path,
      from: frozen.hash,
      to: frozen.hash,
      grant_id: "aa".repeat(32),
    });
    assert.equal(resolved.ok, true);
    assert.equal(resolved.status, "applied");
    assert.equal(readFileSync(join(destA, "out", "MARKER"), "utf8"), "hello-file\n");

    const skipped = await executeFileGrant({
      grant: {
        command_id: "C-skip",
        dest: { path: "no-consume", slot: "publish-files" },
        precondition: "0".repeat(40),
        precondition_source: PRECONDITION_SOURCE.applier,
        grant_id: "99".repeat(32),
        effect_type: EFFECT_TYPE.fileWrite,
      },
      bytes: "nope\n",
      ticketSock: applier.ticketSock,
    });
    assert.equal(skipped.reason, "grant_mismatch");
    assert.equal(existsSync(join(destA, "no-consume")), false);

    const second = freezeFile("second\n");
    const spent = [];
    const executed = await executeFileGrant({
      grant: {
        command_id: "C-exec",
        dest: { path: "second", slot: "publish-files" },
        precondition: "0".repeat(40),
        precondition_source: PRECONDITION_SOURCE.applier,
        grant_id: "ff".repeat(32),
        effect_type: EFFECT_TYPE.fileWrite,
        approval: "approved",
        valid_until: Date.now() / 1000 + 60,
        manifest: second.manifest,
        effect_id: second.hash,
      },
      bytes: second.bytes,
      ticketSock: applier.ticketSock,
      consumeGrant: (id, receipt) => {
        spent.push({ id, receipt });
        return { ok: true, reason: null };
      },
    });
    assert.equal(executed.ok, true);
    assert.equal(readFileSync(join(destA, "second"), "utf8"), "second\n");
    assert.equal(spent.length, 1);
    assert.equal(spent[0].receipt.status, APPLY_STATUS.applied);

    const bodyA = freezeFile("A\n");
    const bodyB = freezeFile("B\n");
    const raced = await Promise.all(
      Array.from({ length: 30 }, (_, i) => {
        const frozenRace = i % 2 === 0 ? bodyA : bodyB;
        return applyFile({
          dest: { path: "race", slot: "publish-files" },
          bytes: frozenRace.bytes,
          precondition: "0".repeat(40),
          ticketSock: applier.ticketSock,
          grant_id: createHash("sha256").update(`race-${i}`).digest("hex"),
        });
      }),
    );
    assert.equal(raced.filter((row) => row.ok && row.status === APPLY_STATUS.applied).length, 1);
    const raceBody = readFileSync(join(destA, "race"), "utf8");
    assert.equal(raceBody === "A\n" || raceBody === "B\n", true);
    const replaced = await Promise.all(
      Array.from({ length: 30 }, (_, i) =>
        applyFile({
          dest: { path: "race", slot: "publish-files" },
          bytes: `replace-${i}\n`,
          precondition: freezeFile(raceBody).hash,
          ticketSock: applier.ticketSock,
          grant_id: createHash("sha256").update(`replace-${i}`).digest("hex"),
        }),
      ),
    );
    assert.equal(replaced.filter((row) => row.ok && row.status === APPLY_STATUS.applied).length, 1);

    const orphanGrant = "33".repeat(32);
    const orphanLockDir = join(destA, ".gas-file-journal", "locks");
    mkdirSync(orphanLockDir, { recursive: true });
    const orphanLock = join(orphanLockDir, orphanGrant);
    writeFileSync(
      orphanLock,
      JSON.stringify({
        grant_id: orphanGrant,
        path: "orphan",
        from: "0".repeat(40),
        to: frozen.hash,
        dest_root: destA,
        catalog_id: "sha256:" + "e".repeat(64),
      }) + "\n",
    );
    const aged = new Date(Date.now() - 120_000);
    utimesSync(orphanLock, aged, aged);
    const staleLock = await applyFile({
      dest: { path: "orphan", slot: "publish-files" },
      bytes: "other-bytes\n",
      precondition: "0".repeat(40),
      ticketSock: applier.ticketSock,
      grant_id: orphanGrant,
    });
    assert.equal(staleLock.ok, false);
    assert.notEqual(staleLock.status, APPLY_STATUS.applied);
    assert.equal(existsSync(join(destA, "orphan")), false);

    const forgedFrom = `${frozen.hash}\nFORGED`;
    const tkt3 = await issueFileTicket(applier.ticketSock, "publish-files");
    const forged = await fileApplierResolve(applier.ticketSock, {
      ticket: tkt3.ticket,
      path: dest.path,
      from: forgedFrom,
      to: frozen.hash,
      grant_id: "aa".repeat(32),
    });
    assert.equal(forged.ok, false);
    assert.equal(readFileSync(logPath, "utf8").includes("FORGED"), false);
    try {
      execFileSync(
        applier.bin,
        [
          "--roots",
          applier.rootsPath,
          "--op",
          "resolve",
          "--slot",
          "publish-files",
          "--path",
          dest.path,
          "--from",
          forgedFrom,
          "--to",
          frozen.hash,
          "--grant-id",
          "aa".repeat(32),
        ],
        { encoding: "utf8" },
      );
      assert.fail("helper accepted newline from");
    } catch (e) {
      assert.match(String(e.stdout || e.message), /usage/);
    }
    assert.equal(readFileSync(logPath, "utf8").includes("FORGED"), false);
  } finally {
    await applier.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("executeFileGrant refuses missing consumeGrant before the helper", async () => {
  const out = await executeFileGrant({
    grant: {
      command_id: "C-exec",
      dest: { path: "second", slot: "publish-files" },
      precondition: "0".repeat(40),
      precondition_source: PRECONDITION_SOURCE.applier,
      grant_id: "ff".repeat(32),
      effect_type: EFFECT_TYPE.fileWrite,
    },
    bytes: "second\n",
  });
  assert.equal(out.ok, false);
  assert.equal(out.reason, "grant_mismatch");
  assert.equal(out.status, null);
});

test("executeFileGrant replay of a spent applied grant does not call the helper", async () => {
  const frozen = freezeFile("second\n");
  const grant = {
    command_id: "C-exec",
    dest: { path: "second", slot: "publish-files" },
    precondition: "0".repeat(40),
    precondition_source: PRECONDITION_SOURCE.applier,
    grant_id: "ff".repeat(32),
    effect_type: EFFECT_TYPE.fileWrite,
    approval: "approved",
    manifest: frozen.manifest,
    effect_id: frozen.hash,
    consumed_at: 1,
    apply_receipt: { status: APPLY_STATUS.applied, at: 1 },
  };
  const consumeGrant = () => {
    throw new Error("should not consume again");
  };
  const out = await executeFileGrant({ grant, bytes: "second\n", consumeGrant });
  assert.equal(out.ok, true);
  assert.equal(out.reason, "replay");
  assert.equal(out.status, APPLY_STATUS.applied);
  const other = await executeFileGrant({ grant, bytes: "other\n", consumeGrant });
  assert.equal(other.ok, false);
  assert.equal(other.reason, "hash_mismatch");
});

test("executeFileGrant checks approval, expiry, consumed_at, and bytes", async () => {
  const frozen = freezeFile("gated\n");
  const dest = { path: "gated", slot: "publish-files" };
  const consumeGrant = () => {
    throw new Error("should not consume");
  };
  const base = {
    command_id: "C-gated",
    dest,
    approval: "approved",
    valid_until: Date.now() / 1000 + 60,
    precondition: "0".repeat(40),
    precondition_source: PRECONDITION_SOURCE.applier,
    grant_id: "aa".repeat(32),
    effect_type: EFFECT_TYPE.fileWrite,
    manifest: frozen.manifest,
    effect_id: frozen.hash,
  };
  assert.equal(
    (await executeFileGrant({ grant: { ...base, approval: "pending" }, bytes: frozen.bytes, consumeGrant })).reason,
    "invalid_grant",
  );
  assert.equal(
    (await executeFileGrant({ grant: { ...base, valid_until: 1 }, bytes: frozen.bytes, consumeGrant })).reason,
    "grant_expired",
  );
  const replay = await executeFileGrant({
    grant: { ...base, consumed_at: Date.now() / 1000, apply_receipt: { status: APPLY_STATUS.applied } },
    bytes: frozen.bytes,
    consumeGrant,
  });
  assert.equal(replay.ok, true);
  assert.equal(replay.reason, "replay");
  assert.equal(
    (
      await executeFileGrant({
        grant: { ...base, consumed_at: Date.now() / 1000, apply_receipt: { status: APPLY_STATUS.rejected } },
        bytes: frozen.bytes,
        consumeGrant,
      })
    ).reason,
    "already_consumed",
  );
  assert.equal((await executeFileGrant({ grant: base, bytes: "other\n", consumeGrant })).reason, "hash_mismatch");
});

test("with a broker, apply and resolve run only for a grant the broker confirms", { skip: process.platform !== "linux" }, async () => {
  const asked = [];
  const broker = async (msg) => {
    asked.push(msg);
    return { ok: false, error: "writer_lease_not_active" };
  };
  // The broker refuses first, so the helper is never run: it only needs to
  // match the digest it is started with.
  const dir = await mkdtemp(join(tmpdir(), "fx-broker-"));
  const bin = join(dir, "applier");
  writeFileSync(join(dir, "ran"), "");
  writeFileSync(bin, `#!/bin/sh\necho ran >> '${join(dir, "ran")}'\n`, { mode: 0o700 });
  const applier = await startFileApplier({
    catalog: catalogFor([["publish-files", "/var/gas/files"]]),
    bin,
    binSha256: fileApplierDigest(bin),
    broker,
  });
  try {
    const { ticket } = await issueFileTicket(applier.ticketSock, "publish-files");
    const from = "0".repeat(40);
    const to = `sha256:${"c".repeat(64)}`;
    const grant_id = "d".repeat(64);
    const applied = await fileApplierApply(applier.ticketSock, {
      ticket,
      path: "docs/a.txt",
      slot: "publish-files",
      from,
      to,
      grant_id,
      bytes: Buffer.from("x"),
    });
    assert.equal(applied.ok, false);
    assert.equal(applied.reason, "writer_lease_not_active");
    assert.deepEqual(asked, [
      { op: "file.check", grant_id, slot: "publish-files", path: "docs/a.txt", from, to, resolve: false },
    ]);
    const resolved = await fileApplierResolve(applier.ticketSock, { ticket, path: "docs/a.txt", from, to, grant_id });
    assert.equal(resolved.reason, "writer_lease_not_active");
    assert.equal(asked.at(-1).resolve, true);
    assert.equal(readFileSync(join(dir, "ran"), "utf8"), "");
  } finally {
    await applier.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("the pin is file_applier.c's digest", () => {
  assert.equal(fileApplierDigest(FILE_APPLIER_SRC), FILE_APPLIER_SRC_SHA256);
});

test("a source that does not match the pin is not compiled", async () => {
  const dir = await mkdtemp(join(tmpdir(), "fx-pin-"));
  try {
    const src = join(dir, "file_applier.c");
    writeFileSync(src, `${readFileSync(FILE_APPLIER_SRC, "utf8")}\n/* changed */\n`);
    const bin = join(dir, "applier");
    assert.throws(() => compileFileApplier(bin, src), /file_applier_unpinned: .* is sha256:[a-f0-9]{64}, the pin is sha256:/);
    assert.equal(existsSync(bin), false);
    assert.equal(existsSync(`${bin}.c`), false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a given helper without its digest, or with another, is refused at start", { skip: process.platform !== "linux" }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "fx-pin-"));
  try {
    const bin = join(dir, "applier");
    writeFileSync(bin, "#!/bin/sh\n", { mode: 0o700 });
    const catalog = catalogFor([["publish-files", "/var/gas/files"]]);
    const refused = async (opts, pattern) => {
      let started;
      try {
        started = await startFileApplier({ catalog, ...opts });
      } catch (e) {
        assert.match(String(e.message), pattern);
        return;
      }
      await started.close();
      assert.fail(`started with ${JSON.stringify(opts)}`);
    };
    await refused({ bin }, /file_applier_unpinned: a given bin needs binSha256/);
    await refused({ bin, binSha256: "deadbeef" }, /file_applier_unpinned: a given bin needs binSha256/);
    await refused({ bin, binSha256: `sha256:${"0".repeat(64)}` }, /file_applier_unpinned: .* is not sha256:0{64}/);
    await refused({ bin: join(dir, "missing"), binSha256: fileApplierDigest(bin) }, /file_applier_unpinned/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a bare helper name is checked and run as one absolute path, not looked up on PATH", { skip: process.platform !== "linux" }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "fx-bare-"));
  const cwd = process.cwd();
  try {
    writeFileSync(join(dir, "applier"), "#!/bin/sh\n", { mode: 0o700 });
    process.chdir(dir);
    const applier = await startFileApplier({
      catalog: catalogFor([["publish-files", "/var/gas/files"]]),
      bin: "applier",
      binSha256: fileApplierDigest(join(dir, "applier")),
    });
    try {
      assert.equal(applier.bin, join(dir, "applier"));
    } finally {
      await applier.close();
    }
  } finally {
    process.chdir(cwd);
    await rm(dir, { recursive: true, force: true });
  }
});

test("a helper swapped after start is not run", { skip: !linux }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "fx-swap-"));
  const applier = await startFileApplier({ catalog: catalogFor([["publish-files", join(dir, "dest")]]) });
  try {
    mkdirSync(join(dir, "dest"));
    assert.equal(applier.binSha256, fileApplierDigest(applier.bin));
    const dest = { path: "a.txt", slot: "publish-files" };
    assert.equal((await filePrecondition({ ticketSock: applier.ticketSock, dest })).ok, true);

    const ran = join(dir, "ran");
    const swapped = `${applier.bin}.new`;
    writeFileSync(swapped, `#!/bin/sh\necho ran > '${ran}'\necho '{"ok":true,"precondition":"${"0".repeat(40)}"}'\n`, { mode: 0o700 });
    renameSync(swapped, applier.bin);
    const pre = await filePrecondition({ ticketSock: applier.ticketSock, dest });
    assert.equal(pre.ok, false);
    assert.equal(pre.reason, "applier_changed");
    const applied = await applyFile({
      dest,
      bytes: freezeFile("x\n").bytes,
      precondition: "0".repeat(40),
      ticketSock: applier.ticketSock,
      grant_id: "ab".repeat(32),
    });
    assert.equal(applied.ok, false);
    assert.equal(applied.reason, "applier_changed");
    assert.equal(existsSync(ran), false);
    assert.equal(existsSync(join(dir, "dest", "a.txt")), false);
  } finally {
    await applier.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("compile helper rejects dest_root even before a socket exists", { skip: !linux }, () => {
  const bin = join(tmpdir(), `gas-file-bin-${Date.now()}`);
  compileFileApplier(bin);
  try {
    execFileSync(bin, ["--dest-root", "/tmp", "--roots", "/dev/null", "--op", "hash", "--slot", "x", "--path", "a"], {
      encoding: "utf8",
    });
    assert.fail("accepted");
  } catch (e) {
    assert.match(String(e.stdout || ""), /dest_root_not_allowed/);
  }
});

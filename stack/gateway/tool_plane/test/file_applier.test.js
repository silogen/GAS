// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, linkSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { normalizeEgress, proposerView } from "../../../shared/catalog.js";
import { APPLY_STATUS, EFFECT_TYPE, PRECONDITION_SOURCE, canonicalDest } from "../../../shared/effect_grant.js";
import { applyFile, executeFileGrant, filePrecondition, freezeFile } from "../../../shared/effect_file.js";
import {
  FILE_APPLIER_SRC,
  compileFileApplier,
  fileApplierApply,
  fileApplierResolve,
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
      description: "Write a file.",
      envelope: "WriteCapable",
      authority_boundary: true,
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
  assert.equal(src.includes("intent") && src.includes("receipt"), true);
  assert.doesNotMatch(src, /realpath|lstat/);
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
    const dest = { path: "out/MARKER", slot: "publish-files" };
    const frozen = freezeFile("hello-file\n");
    const pre = await filePrecondition({ ticketSock: applier.ticketSock, dest });
    assert.equal(pre.ok, true);
    assert.equal(pre.source, PRECONDITION_SOURCE.applier);
    assert.equal(pre.precondition, "0".repeat(40));

    assert.equal((await applyFile({ destRoot: destA, dest, bytes: frozen.bytes, ticketSock: applier.ticketSock })).reason, "dest_root_not_allowed");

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

    try {
      execFileSync(applier.bin, ["--dest-root", destB, "--op", "hash", "--slot", "publish-files", "--path", "x"], {
        encoding: "utf8",
      });
      assert.fail("helper accepted dest_root");
    } catch (e) {
      assert.match(String(e.stdout || e.message), /dest_root_not_allowed/);
    }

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

    const executed = await executeFileGrant({
      grant: {
        command_id: "C-exec",
        dest: { path: "second", slot: "publish-files" },
        precondition: "0".repeat(40),
        precondition_source: PRECONDITION_SOURCE.applier,
        grant_id: "ff".repeat(32),
        effect_type: EFFECT_TYPE.fileWrite,
      },
      bytes: "second\n",
      ticketSock: applier.ticketSock,
    });
    assert.equal(executed.ok, true);
    assert.equal(readFileSync(join(destA, "second"), "utf8"), "second\n");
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

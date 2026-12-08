#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Halo: file.write hop. Catalog pins dest_root. Ticket is a slot index.
// openat2 + st_nlink policy. Not a boundary: the gateway can still write.

import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, linkSync, mkdirSync, readFileSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { mkdir, rm } from "node:fs/promises";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { SqliteEventSink } from "../gateway/tool_plane/sqlite_events.js";
import { LEASE_OP } from "../shared/lease_authority.js";
import { ENVELOPE } from "../shared/envelope_policy.js";
import { APPLY_STATUS, EFFECT_TYPE, PRECONDITION_SOURCE } from "../shared/effect_grant.js";
import { applyFile, executeFileGrant, filePrecondition, freezeFile } from "../shared/effect_file.js";
import { fileApplierApply, fileApplierResolve, fileSlotsFromCatalog, issueFileTicket, startFileApplier } from "../shared/file_applier.js";

const STACK = resolve(fileURLToPath(new URL("..", import.meta.url)));

function fail(msg) {
  console.error(`FAIL ${msg}`);
  process.exit(1);
}

if (process.platform !== "linux") fail("linux openat2 required");

const isolate = resolve(process.env.FILE_HALO_ISOLATE || join(STACK, "artifacts", "file-hop-halo"));
await rm(isolate, { recursive: true, force: true });
await mkdir(isolate, { recursive: true });
const destA = join(isolate, "dest-a");
const destB = join(isolate, "dest-b");
const outside = join(isolate, "outside");
mkdirSync(destA, { recursive: true });
mkdirSync(destB, { recursive: true });
mkdirSync(outside, { recursive: true });

const catalog = {
  source: "halo-file-hop",
  note: "Operator-pinned dest_root. Jev never sees egress.",
  rows: [
    {
      label: "FilePublish",
      role_id: 0,
      description: "Write an approved file into the operator dest root.",
      envelope: "WriteCapable",
      authority_boundary: true,
      project: "local",
      approval: "require_approval",
      egress: [{ audience: "file", slot: "publish-files", dest_root: destA, scopes: ["file.write"] }],
    },
    {
      label: "FileOther",
      role_id: 1,
      description: "Second operator root.",
      envelope: "WriteCapable",
      authority_boundary: true,
      project: "local",
      approval: "require_approval",
      egress: [{ audience: "file", slot: "other-files", dest_root: destB, scopes: ["file.write"] }],
    },
  ],
};

try {
  fileSlotsFromCatalog({
    source: "halo-file-hop",
    rows: [
      { ...catalog.rows[0], egress: [{ audience: "file", slot: "publish-files", dest_root: destA, scopes: ["file.write"] }] },
      { ...catalog.rows[1], egress: [{ audience: "file", slot: "other-files", dest_root: join(destA, "nested"), scopes: ["file.write"] }] },
    ],
  });
  fail("nested dest_root accepted");
} catch (e) {
  if (!String(e.message || e).includes("nested")) fail(`nested dest_root: ${e.message || e}`);
}

const applier = await startFileApplier({ catalog });
if (!applier.ticketSock.startsWith(`${applier.runDir}/`) || applier.bin !== join(applier.runDir, "applier")) {
  fail("socket/bin not in 0700 run dir");
}
const sink = new SqliteEventSink({ dbPath: join(isolate, "audit.db") });
sink.applyLeaseCommand({ command_id: "mint:L-ROOT", op: LEASE_OP.mint, lease_id: "L-ROOT" });
sink.applyLeaseCommand({
  command_id: "mint:L-TEST",
  op: LEASE_OP.mint,
  lease_id: "L-TEST",
  parent_lease_id: "L-ROOT",
  envelope: ENVELOPE.ExecuteLocal,
  egress: [],
});
sink.applyLeaseCommand({
  command_id: "mint:L-PUB",
  op: LEASE_OP.mint,
  lease_id: "L-PUB",
  parent_lease_id: "L-ROOT",
  envelope: ENVELOPE.WriteCapable,
  egress: catalog.rows[0].egress,
});

const dest = { path: "out/MARKER", slot: "publish-files" };
const frozen = freezeFile("halo-file-hop\n");
if (!frozen.ok) fail("freeze");

const pre = await filePrecondition({ ticketSock: applier.ticketSock, dest });
if (!pre.ok || pre.source !== PRECONDITION_SOURCE.applier) fail(`precondition ${pre.reason}`);
if (pre.precondition !== "0".repeat(40)) fail("empty dest should be zeros");

const rooted = await applyFile({
  destRoot: destA,
  dest,
  bytes: frozen.bytes,
  ticketSock: applier.ticketSock,
});
if (rooted.reason !== "dest_root_not_allowed") fail(`dest_root arg ${rooted.reason}`);

const minted = sink.recordPublishGrant({
  command_id: "C-file",
  publish_lease_id: "L-PUB",
  writer_lease_id: "L-TEST",
  dest,
  approval: "approved",
  manifest: frozen.manifest,
  effect_id: frozen.hash,
  precondition: pre.precondition,
  precondition_source: pre.source,
  effect_type: EFFECT_TYPE.fileWrite,
});
if (!minted.ok) fail(`grant ${minted.reason}`);
if (JSON.stringify(minted.grant.dest).includes("dest_root")) fail("grant dest leaked dest_root");

const wrongSlot = sink.recordPublishGrant({
  command_id: "C-file-slot",
  publish_lease_id: "L-PUB",
  writer_lease_id: "L-TEST",
  dest: { path: "out/MARKER", slot: "other-files" },
  approval: "approved",
  manifest: frozen.manifest,
  effect_id: frozen.hash,
  precondition: pre.precondition,
  precondition_source: pre.source,
  effect_type: EFFECT_TYPE.fileWrite,
});
if (wrongSlot.ok) fail("minted other-files on L-PUB");

const noConsume = () => {
  throw new Error("should not consume");
};

const ungated = await executeFileGrant({
  grant: { ...minted.grant, approval: "pending" },
  bytes: frozen.bytes,
  ticketSock: applier.ticketSock,
  consumeGrant: noConsume,
});
if (ungated.ok || ungated.reason !== "invalid_grant") fail(`approval ${ungated.reason}`);

const expired = await executeFileGrant({
  grant: { ...minted.grant, valid_until: 1 },
  bytes: frozen.bytes,
  ticketSock: applier.ticketSock,
  consumeGrant: noConsume,
});
if (expired.reason !== "grant_expired") fail(`expired ${expired.reason}`);

const mismatch = await executeFileGrant({
  grant: minted.grant,
  bytes: "other-bytes\n",
  ticketSock: applier.ticketSock,
  consumeGrant: noConsume,
});
if (mismatch.reason !== "hash_mismatch") fail(`bytes ${mismatch.reason}`);

const replayed = await executeFileGrant({
  grant: {
    ...minted.grant,
    consumed_at: Date.now() / 1000,
    apply_receipt: { status: APPLY_STATUS.applied },
  },
  bytes: frozen.bytes,
  ticketSock: applier.ticketSock,
  consumeGrant: noConsume,
});
if (!replayed.ok || replayed.reason !== "replay") fail(`replay ${replayed.reason}`);

const swapped = await executeFileGrant({
  grant: {
    ...minted.grant,
    consumed_at: Date.now() / 1000,
    apply_receipt: { status: APPLY_STATUS.applied },
  },
  bytes: "other-bytes\n",
  ticketSock: applier.ticketSock,
  consumeGrant: noConsume,
});
if (swapped.reason !== "hash_mismatch") fail(`hash-before-replay ${swapped.reason}`);

const applied = await executeFileGrant({
  grant: minted.grant,
  bytes: frozen.bytes,
  ticketSock: applier.ticketSock,
  consumeGrant: (id, receipt) => sink.consumePublishGrant(id, receipt),
});
if (!applied.ok || applied.status !== APPLY_STATUS.applied) fail(`apply ${applied.reason}`);
const wrote = readFileSync(join(destA, "out", "MARKER"), "utf8");
if (wrote !== "halo-file-hop\n") fail("dest bytes");

const retrySame = await applyFile({
  dest,
  bytes: frozen.bytes,
  precondition: pre.precondition,
  grant_id: minted.grant.grant_id,
  ticketSock: applier.ticketSock,
});
if (!retrySame.ok || retrySame.status !== APPLY_STATUS.applied) fail(`same-grant retry ${retrySame.reason}`);

const logPathEarly = join(destA, ".gas-file-journal", "log");
const intentsOnly =
  readFileSync(logPathEarly, "utf8")
    .split("\n")
    .filter((l) => l.includes('"kind":"intent"'))
    .join("\n") + "\n";
writeFileSync(logPathEarly, intentsOnly);
const lostReceipt = await applyFile({
  dest,
  bytes: frozen.bytes,
  precondition: pre.precondition,
  grant_id: minted.grant.grant_id,
  ticketSock: applier.ticketSock,
});
if (!lostReceipt.ok || lostReceipt.status !== APPLY_STATUS.applied) fail(`lost receipt ${lostReceipt.reason}`);

const ledgerRetry = await executeFileGrant({
  grant: sink.publishGrant("C-file"),
  bytes: frozen.bytes,
  ticketSock: applier.ticketSock,
  consumeGrant: (id, receipt) => sink.consumePublishGrant(id, receipt),
});
if (!ledgerRetry.ok || ledgerRetry.status !== APPLY_STATUS.applied) fail(`ledger retry ${ledgerRetry.reason}`);

const skipped = await executeFileGrant({
  grant: {
    ...minted.grant,
    command_id: "C-skip",
    dest: { path: "no-consume", slot: "publish-files" },
    grant_id: "99".repeat(32),
    consumed_at: null,
    apply_receipt: null,
  },
  bytes: "nope\n",
  ticketSock: applier.ticketSock,
});
if (skipped.reason !== "grant_mismatch") fail(`missing consumeGrant ${skipped.reason}`);
if (existsSync(join(destA, "no-consume"))) fail("wrote without consumeGrant");

const stale = await applyFile({
  dest,
  bytes: frozen.bytes,
  precondition: pre.precondition,
  ticketSock: applier.ticketSock,
});
if (stale.reason !== "stale" || stale.status !== APPLY_STATUS.stale) fail(`stale ${stale.reason}`);

const escape = await applyFile({
  dest: { path: "../outside/pwn", slot: "publish-files" },
  bytes: "x",
  ticketSock: applier.ticketSock,
});
if (escape.ok || existsSync(join(outside, "pwn"))) fail("path escape");
if (escape.reason === "not_wired") fail("escape must not look like not_wired");

symlinkSync(outside, join(destA, "link"));
const viaLink = await applyFile({
  dest: { path: "link/pwn", slot: "publish-files" },
  bytes: "x",
  ticketSock: applier.ticketSock,
});
if (viaLink.ok || existsSync(join(outside, "pwn"))) fail("symlink escape");

const tktA = await issueFileTicket(applier.ticketSock, "publish-files");
const cross = await fileApplierApply(applier.ticketSock, {
  ticket: tktA.ticket,
  slot: "other-files",
  path: "stolen",
  from: "0".repeat(40),
  to: frozen.hash,
  grant_id: "ab".repeat(20),
  bytes: frozen.bytes,
});
if (cross.ok || existsSync(join(destB, "stolen"))) fail("cross-slot");

const destRootBody = await fileApplierApply(applier.ticketSock, {
  ticket: tktA.ticket,
  path: "out/OTHER",
  from: "0".repeat(40),
  to: frozen.hash,
  grant_id: "cd".repeat(20),
  bytes: frozen.bytes,
  dest_root: destB,
});
if (destRootBody.reason !== "dest_root_not_allowed") fail(`body dest_root ${destRootBody.reason}`);

const sneaky = await fileApplierApply(applier.ticketSock, {
  ticket: tktA.ticket,
  path: "out/OTHER",
  from: "0".repeat(40),
  to: frozen.hash,
  grant_id: "cd".repeat(20),
  bytes: frozen.bytes,
  destination: destB,
});
if (sneaky.reason !== "dest_root_not_allowed") fail(`allowlist ${sneaky.reason}`);

try {
  execFileSync(applier.bin, ["--dest-root", destB, "--op", "hash", "--slot", "publish-files", "--path", "x"], {
    encoding: "utf8",
  });
  fail("helper accepted --dest-root");
} catch (e) {
  const text = `${e.stdout || ""}${e.stderr || ""}${e.message || ""}`;
  if (!text.includes("dest_root_not_allowed")) fail(`helper dest_root: ${text}`);
}

execFileSync("mkfifo", [join(destA, "pipe")]);
const fifo = await applyFile({
  dest: { path: "pipe", slot: "publish-files" },
  bytes: "x",
  ticketSock: applier.ticketSock,
});
if (fifo.ok || fifo.reason !== "not_a_file") fail(`fifo ${fifo.reason}`);

const viaFile = await applyFile({
  dest: { path: "out/MARKER/x", slot: "publish-files" },
  bytes: "x",
  ticketSock: applier.ticketSock,
});
if (viaFile.ok || viaFile.reason === "escape") fail(`enotdir ${viaFile.reason}`);

writeFileSync(join(destA, "big"), Buffer.alloc(8 * 1024 * 1024 + 1));
const big = await filePrecondition({
  ticketSock: applier.ticketSock,
  dest: { path: "big", slot: "publish-files" },
});
if (big.reason !== "too_large") fail(`too_large ${big.reason}`);

chmodSync(join(destA, "out", "MARKER"), 0o000);
const denied = await filePrecondition({
  ticketSock: applier.ticketSock,
  dest: { path: "out/MARKER", slot: "publish-files" },
});
chmodSync(join(destA, "out", "MARKER"), 0o644);
if (denied.reason !== "permission") fail(`permission ${denied.reason}`);

writeFileSync(join(outside, "secret"), "host-secret\n");
linkSync(join(outside, "secret"), join(destA, "linked"));
const linked = await applyFile({
  dest: { path: "linked", slot: "publish-files" },
  bytes: "x",
  ticketSock: applier.ticketSock,
});
if (linked.ok || linked.reason !== "hardlink") fail(`hardlink ${linked.reason}`);

const same = await applyFile({
  dest,
  bytes: frozen.bytes,
  precondition: frozen.hash,
  grant_id: "22".repeat(32),
  ticketSock: applier.ticketSock,
});
if (!same.ok || same.status !== APPLY_STATUS.applied) fail(`from==to ${same.reason}`);

const log = readFileSync(join(destA, ".gas-file-journal", "log"), "utf8");
if (!log.includes('"kind":"intent"') || !log.includes('"kind":"receipt"')) fail("journal");
if (!log.includes('"dest_root":') || !log.includes('"catalog_id":') || !log.includes(destA)) {
  fail("journal dest_root/catalog_id");
}

const grant = sink.publishGrant("C-file");
if (!grant?.consumed_at || grant.apply_receipt?.status !== APPLY_STATUS.applied) fail("receipt");
if (grant.precondition_source !== PRECONDITION_SOURCE.applier) fail("precondition_source");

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
if (raced.filter((row) => row.ok && row.status === APPLY_STATUS.applied).length !== 1) {
  fail("concurrent CAS both applied");
}
const raceBody = readFileSync(join(destA, "race"), "utf8");
if (raceBody !== "A\n" && raceBody !== "B\n") fail("race dest");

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
if (staleLock.ok || staleLock.status === APPLY_STATUS.applied) fail(`stale_lock ${staleLock.reason}`);
if (existsSync(join(destA, "orphan"))) fail("stale_lock wrote dest");

const forgedFrom = `${frozen.hash}\nFORGED`;
const tktForge = await issueFileTicket(applier.ticketSock, "publish-files");
const forged = await fileApplierResolve(applier.ticketSock, {
  ticket: tktForge.ticket,
  path: dest.path,
  from: forgedFrom,
  to: frozen.hash,
  grant_id: "aa".repeat(32),
});
if (forged.ok) fail("resolve accepted newline from");
if (log.includes("FORGED")) fail("journal forged before helper");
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
  fail("helper accepted newline from");
} catch (e) {
  const text = `${e.stdout || ""}${e.stderr || ""}${e.message || ""}`;
  if (!text.includes("usage")) fail(`helper newline: ${text}`);
}
const logAfter = readFileSync(join(destA, ".gas-file-journal", "log"), "utf8");
if (logAfter.includes("FORGED")) fail("journal forged by resolve");

await applier.close();
sink.close();
console.log("PASS file hop");
console.log(`DEST ${destA}`);
console.log(`GRANT ${grant.grant_id}`);
void STACK;

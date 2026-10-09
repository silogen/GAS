#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Halo: file.write hop. Catalog pins dest_root. Ticket is a slot index.
// openat2 + st_nlink policy. Not a boundary: the gateway can still write.

import { execFileSync } from "node:child_process";
import { existsSync, linkSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { mkdir, rm } from "node:fs/promises";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { SqliteEventSink } from "../gateway/tool_plane/sqlite_events.js";
import { LEASE_OP } from "../shared/lease_authority.js";
import { ENVELOPE } from "../shared/envelope_policy.js";
import { APPLY_STATUS, EFFECT_TYPE, PRECONDITION_SOURCE } from "../shared/effect_grant.js";
import { applyFile, executeFileGrant, filePrecondition, freezeFile } from "../shared/effect_file.js";
import { fileApplierApply, issueFileTicket, startFileApplier } from "../shared/file_applier.js";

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
      description: "Write an approved file into the operator dest root.",
      envelope: "WriteCapable",
      authority_boundary: true,
      approval: "require_approval",
      egress: [{ audience: "file", slot: "publish-files", dest_root: destA, scopes: ["file.write"] }],
    },
    {
      label: "FileOther",
      description: "Second operator root.",
      envelope: "WriteCapable",
      authority_boundary: true,
      approval: "require_approval",
      egress: [{ audience: "file", slot: "other-files", dest_root: destB, scopes: ["file.write"] }],
    },
  ],
};

const applier = await startFileApplier({ catalog });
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

const applied = await executeFileGrant({
  grant: minted.grant,
  bytes: frozen.bytes,
  ticketSock: applier.ticketSock,
  consumeGrant: (id, receipt) => sink.consumePublishGrant(id, receipt),
});
if (!applied.ok || applied.status !== APPLY_STATUS.applied) fail(`apply ${applied.reason}`);
const wrote = readFileSync(join(destA, "out", "MARKER"), "utf8");
if (wrote !== "halo-file-hop\n") fail("dest bytes");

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

try {
  execFileSync(applier.bin, ["--dest-root", destB, "--op", "hash", "--slot", "publish-files", "--path", "x"], {
    encoding: "utf8",
  });
  fail("helper accepted --dest-root");
} catch (e) {
  const text = `${e.stdout || ""}${e.stderr || ""}${e.message || ""}`;
  if (!text.includes("dest_root_not_allowed")) fail(`helper dest_root: ${text}`);
}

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

await applier.close();
sink.close();
console.log("PASS file hop");
console.log(`DEST ${destA}`);
console.log(`GRANT ${grant.grant_id}`);
void STACK;

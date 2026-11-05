#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Move a ledger to a new writer on this desk (shared/ledger_promote.js,
// freeze §8.6). Run as root by platforms/halo/promote_ledger.sh.
//
//   promote_ledger.mjs --source OLD_AUDIT_DB --target NEW_AUDIT_DB
//                      [--owner UID:GID] [--witness URL] [--witness-pubkey FILE]
//                      [--side-target GATEWAY_AUDIT_DB --side-owner UID:GID]
//
// --side-target: where the gateway's wallet, state tree and fallback log go
// when the ledger's writer is another account (the broker); default --target.
//
// Prints the manifest on success. Exit 1 when refused (the source is left as
// it was), 2 on a usage error.

import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";

import { PromoteRefused, promoteLedger } from "../shared/ledger_promote.js";

const { values: opts } = parseArgs({
  options: {
    source: { type: "string" },
    target: { type: "string" },
    owner: { type: "string" },
    witness: { type: "string" },
    "witness-pubkey": { type: "string" },
    "side-target": { type: "string" },
    "side-owner": { type: "string" },
  },
});

function usage(msg) {
  process.stderr.write(
    `promote_ledger: ${msg}\nusage: promote_ledger.mjs --source OLD --target NEW [--owner UID:GID] ` +
      "[--witness URL] [--witness-pubkey FILE] [--side-target GATEWAY_AUDIT_DB --side-owner UID:GID]\n",
  );
  process.exit(2);
}

function ids(flag, value) {
  if (!value) return null;
  const m = value.match(/^(\d+):(\d+)$/);
  if (!m) usage(`${flag} is UID:GID`);
  return { uid: Number(m[1]), gid: Number(m[2]) };
}

if (!opts.source || !opts.target) usage("--source and --target are required");
if (Boolean(opts["side-target"]) !== Boolean(opts["side-owner"])) usage("--side-target and --side-owner go together");
const owner = ids("--owner", opts.owner);
const sideOwner = ids("--side-owner", opts["side-owner"]);

try {
  const manifest = await promoteLedger({
    source: opts.source,
    target: opts.target,
    owner,
    ...(opts["side-target"] ? { sideTarget: opts["side-target"], sideOwner } : {}),
    witnessUrl: opts.witness || "",
    witnessPublicKeyPem: opts["witness-pubkey"] ? readFileSync(opts["witness-pubkey"], "utf8") : null,
  });
  process.stdout.write(`${JSON.stringify(manifest, null, 2)}\n`);
} catch (e) {
  process.stderr.write(`promote_ledger: ${e instanceof PromoteRefused ? "refused: " : ""}${e.message || e}\n`);
  process.exit(1);
}

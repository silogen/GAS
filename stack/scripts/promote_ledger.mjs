#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Move a ledger to a new writer on this desk (shared/ledger_promote.js,
// freeze §8.6). Run as root by platforms/halo/promote_ledger.sh.
//
//   promote_ledger.mjs --source OLD_AUDIT_DB --target NEW_AUDIT_DB
//                      [--owner UID:GID] [--witness URL] [--witness-pubkey FILE]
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
  },
});

function usage(msg) {
  process.stderr.write(`promote_ledger: ${msg}\nusage: promote_ledger.mjs --source OLD --target NEW [--owner UID:GID] [--witness URL] [--witness-pubkey FILE]\n`);
  process.exit(2);
}

if (!opts.source || !opts.target) usage("--source and --target are required");
let owner = null;
if (opts.owner) {
  const m = opts.owner.match(/^(\d+):(\d+)$/);
  if (!m) usage("--owner is UID:GID");
  owner = { uid: Number(m[1]), gid: Number(m[2]) };
}

try {
  const manifest = await promoteLedger({
    source: opts.source,
    target: opts.target,
    owner,
    witnessUrl: opts.witness || "",
    witnessPublicKeyPem: opts["witness-pubkey"] ? readFileSync(opts["witness-pubkey"], "utf8") : null,
  });
  process.stdout.write(`${JSON.stringify(manifest, null, 2)}\n`);
} catch (e) {
  process.stderr.write(`promote_ledger: ${e instanceof PromoteRefused ? "refused: " : ""}${e.message || e}\n`);
  process.exit(1);
}

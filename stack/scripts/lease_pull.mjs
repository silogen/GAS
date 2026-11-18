#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// node scripts/lease_pull.mjs <lease dir> <base dir> <checkout>
//
// Brings a turn lease's files into a host checkout the way the session door's
// pull does (shared/project_tree.js pullInto), for a harness run that holds
// the lease directory itself (tests/agent_harness_integrations/claude_code/
// run_swebench_client.sh). <base dir> is what the work started from, the
// work-root the lease was seeded from: a file the lease changed is written, a
// file it deleted is removed, and a file the checkout changed since is kept
// and reported. Nothing goes into .git, the directory core.hooksPath names, a
// hook manager's files, a git config the checkout reads, a tool's config
// directory, or through a link; links and special files in the lease are left
// out, and so are names that commonly hold credentials. Prints
// { written, removed, conflicts } as JSON.

import { closeSync, constants, fstatSync, openSync, readSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { landingRules } from "../gateway/project_client.js";
import { LEASE_OWN, credentialName, guardedDirs, mayLeaveWork, pullInto, scanTree } from "../shared/project_tree.js";

const NOFOLLOW = constants.O_NOFOLLOW ?? 0;

const keep = (rel, isDir) => mayLeaveWork(rel) && !credentialName(rel, { isDir });
const factsOf = (files) => Object.fromEntries([...files].map(([rel, f]) => [rel, { sha256: f.sha256, exec: f.exec }]));

/** Each of `rels` below `root` into the sink onFile gives, never through a link. */
async function readLease(root, rels, onFile, onGone) {
  const buf = Buffer.alloc(1 << 20);
  for (const rel of rels) {
    let fd = null;
    try {
      fd = openSync(join(root, rel), constants.O_RDONLY | NOFOLLOW);
      const st = fstatSync(fd);
      if (!st.isFile()) throw Object.assign(new Error("not a regular file"), { code: "EINVAL" });
      const sink = onFile({ path: rel, size: st.size, exec: (st.mode & 0o100) !== 0 });
      if (!sink) continue;
      try {
        for (let n; (n = readSync(fd, buf, 0, buf.length, null)) > 0; ) sink.write(Buffer.from(buf.subarray(0, n)));
      } catch (e) {
        sink.abort();
        throw e;
      }
      sink.close();
    } catch (e) {
      if (!["ENOENT", "ELOOP", "EINVAL", "ENOTDIR", "EISDIR"].includes(e.code)) throw e;
      onGone(rel);
    } finally {
      if (fd !== null) closeSync(fd);
    }
  }
}

export async function pullLease({ lease, base, checkout }) {
  const rules = landingRules(checkout);
  const done = await pullInto({
    checkout,
    remote: factsOf(scanTree(lease, { skipTop: LEASE_OWN, keep }).files),
    baseline: factsOf(scanTree(base, { skipTop: LEASE_OWN, keep }).files),
    guard: guardedDirs(checkout, rules.hooks ? [rules.hooks] : []),
    held: rules.held,
    fetch: (rels, onFile, onGone) => readLease(lease, rels, onFile, onGone),
  });
  return { written: done.written, removed: done.removed, conflicts: done.conflicts };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const [lease, base, checkout] = process.argv.slice(2);
  if (!lease || !base || !checkout) {
    console.error("usage: lease_pull.mjs <lease dir> <base dir> <checkout>");
    process.exit(2);
  }
  process.stdout.write(`${JSON.stringify(await pullLease({ lease, base, checkout }))}\n`);
}

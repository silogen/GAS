// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A ledger that moved to a new writer (ledger_promote.js, freeze §8.6) leaves
// this file at its old path. A sink refuses to open it, so the old writer
// cannot resume there; an empty path would have started a second history.

import { closeSync, openSync, readSync, writeFileSync } from "node:fs";

const MAGIC = "GAS-LEDGER-MOVED v1\n";

/** The tombstone at `path`, or null when there is none (or a ledger). */
export function readTombstone(path) {
  let fd;
  try {
    fd = openSync(path, "r");
  } catch {
    return null;
  }
  try {
    const buf = Buffer.alloc(4096);
    const n = readSync(fd, buf, 0, buf.length, 0);
    const text = buf.subarray(0, n).toString("utf8");
    if (!text.startsWith(MAGIC)) return null;
    try {
      return JSON.parse(text.slice(MAGIC.length));
    } catch {
      return {};
    }
  } finally {
    closeSync(fd);
  }
}

/** Fails if anything is at `path`: the old ledger has to be moved aside first. */
export function writeTombstone(path, info) {
  writeFileSync(path, `${MAGIC}${JSON.stringify(info)}\n`, { mode: 0o444, flag: "wx" });
}

export function movedMessage(path, info) {
  const at = Number.isFinite(info?.at) ? ` on ${new Date(info.at * 1000).toISOString()}` : "";
  if (info?.promoting_to && !info.moved_to) {
    return `ledger ${path} is being moved to ${info.promoting_to} (since${at || " an unknown time"}; the ledger is held at ${info.held_at}); this path is fenced (freeze §8.6)`;
  }
  return `ledger ${path} moved to ${info?.moved_to || "another writer"}${at}; this path is fenced (freeze §8.6)`;
}

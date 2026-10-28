// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The gateway's own log lines, kept beside the ledger in <AUDIT_DB>.log as
// well as on stderr, for operators debugging the gateway: diagnostics and its
// running commentary, which are not ledger events. The file copy is stamped
// with the time and session and redacted as the ledger redacts a command. It
// sits beside AUDIT_DB, never under the state root, so no lease's policy
// grants it, and it is not part of the ledger snapshots, so it is not shipped.

import { appendFileSync, renameSync, statSync } from "node:fs";
import { format } from "node:util";

import { redactCommand } from "./axis.js";

const DEFAULT_MAX_BYTES = 10 * 1024 * 1024;

/** <AUDIT_DB>.log; GATEWAY_LOG names another file, or turns it off. */
export function debugLogPath(auditDb, env = process.env) {
  const set = String(env.GATEWAY_LOG ?? "").trim();
  if (set === "off") return null;
  return set || `${auditDb || "./audit.db"}.log`;
}

/**
 * A log function for `prefix` (`[gateway]`): each line goes to stderr as
 * before and to the file at `path`, which moves to `<path>.1` once it would
 * pass `maxBytes`. A file it cannot write is reported once on stderr, then
 * left alone.
 */
export function createDebugLog({ path, prefix, session = null, maxBytes = DEFAULT_MAX_BYTES, stderr = process.stderr }) {
  let size = 0;
  let broken = !path;
  if (path) {
    try {
      size = statSync(path).size;
    } catch {
      size = 0;
    }
  }
  const stamp = session ? ` session=${session}` : "";
  return (...args) => {
    const text = format(prefix, ...args);
    stderr.write(`${text}\n`);
    if (broken) return;
    const line = `${new Date().toISOString()}${stamp} ${redactCommand(text)}\n`;
    const bytes = Buffer.byteLength(line);
    try {
      if (size > 0 && size + bytes > maxBytes) {
        renameSync(path, `${path}.1`);
        size = 0;
      }
      appendFileSync(path, line, { mode: 0o600 });
      size += bytes;
    } catch (e) {
      broken = true;
      stderr.write(`${prefix} debug log ${path} unavailable (${e.code || e.message}); logging to stderr only\n`);
    }
  };
}

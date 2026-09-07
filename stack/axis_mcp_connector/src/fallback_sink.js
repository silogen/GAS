// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Append-only JSONL fallback when the SQLite audit sink cannot record.
//
// Used for block_reason=audit_unavailable: the fail-closed event cannot be
// written to the DB that just failed, or the DB shows a clean session that
// never happened. This file does not use better-sqlite3.

import { appendFileSync } from "node:fs";

export function defaultFallbackPath(auditDb, env = process.env) {
  if (env.AUDIT_FALLBACK) return env.AUDIT_FALLBACK;
  return `${auditDb || "./audit.db"}.fallback.jsonl`;
}

export class JsonlFallbackSink {
  #path;
  #log;

  constructor({ filePath, log = console.error } = {}) {
    this.#path = filePath;
    this.#log = log;
  }

  get path() {
    return this.#path;
  }

  /**
   * Append one event. Returns true if the line hit disk.
   * Always logs a one-line marker to stderr so syslog can still catch it
   * if the fallback file itself is unwritable.
   */
  emit(event) {
    const line = JSON.stringify(event);
    this.#log(
      "[axis-mcp] AUDIT_UNAVAILABLE",
      `session=${event.identity?.session ?? "?"}`,
      `seq=${event.command?.seq ?? "?"}`,
      `block_reason=${event.block_reason ?? "?"}`,
    );
    try {
      appendFileSync(this.#path, `${line}\n`);
      return true;
    } catch (e) {
      this.#log("[axis-mcp] AUDIT_FALLBACK write failed:", e.message || e);
      return false;
    }
  }
}

/**
 * SQLite if it is up; always also JSONL+stderr when the event is an
 * audit_unavailable block (or SQLite is down).
 */
export function emitDurable({ sqliteSink, fallbackSink, event }) {
  const sqliteOk = Boolean(sqliteSink?.ok?.());
  if (sqliteOk) {
    sqliteSink.emit(event);
  }
  const needFallback =
    !sqliteOk || event.block_reason === "audit_unavailable";
  let fallbackOk = false;
  if (needFallback && fallbackSink) {
    fallbackOk = fallbackSink.emit(event);
  }
  return { sqliteOk, fallbackOk, needFallback };
}

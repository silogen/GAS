// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Append-only JSONL fallback when the SQLite audit sink cannot record.
//
// Used for block_reason=audit_unavailable: the fail-closed event cannot be
// written to the DB that just failed, or the DB shows a clean session that
// never happened. This file does not use better-sqlite3. It implements the
// sink interface (shared/sink_contract.js).

import { appendFileSync } from "node:fs";

export function defaultFallbackPath(auditDb, env = process.env) {
  if (env.AUDIT_FALLBACK) return env.AUDIT_FALLBACK;
  return `${auditDb || "./audit.db"}.fallback.jsonl`;
}

export class JsonlFallbackSink {
  #path;
  #log;
  #dropped = 0;
  #lastError = null;
  #closed = false;

  constructor({ filePath, log = console.error } = {}) {
    this.#path = filePath;
    this.#log = log;
  }

  get path() {
    return this.#path;
  }

  /** True if every event handed to emit() reached the file. Sticky. */
  ok() {
    return this.#dropped === 0;
  }

  health() {
    return { ok: this.ok(), target: this.#path, dropped: this.#dropped, lastError: this.#lastError };
  }

  /**
   * Append one event. Never throws: a line that does not reach the file is
   * counted as dropped. Always logs a one-line marker to stderr so syslog can
   * still catch it if the fallback file itself is unwritable.
   */
  emit(event) {
    this.#log(
      "[axis-mcp] AUDIT_UNAVAILABLE",
      `session=${event?.identity?.session ?? "?"}`,
      `seq=${event?.command?.seq ?? "?"}`,
      `block_reason=${event?.block_reason ?? "?"}`,
    );
    try {
      if (this.#closed) throw new Error("sink is closed");
      const line = JSON.stringify(event);
      if (typeof line !== "string") throw new Error("event is not serialisable to JSON");
      appendFileSync(this.#path, `${line}\n`);
    } catch (e) {
      this.#dropped += 1;
      this.#lastError = e.message || String(e);
      this.#log("[axis-mcp] AUDIT_FALLBACK write failed:", this.#lastError);
    }
    return event;
  }

  /** Every accepted line is already appended. */
  flush() {
    return Promise.resolve();
  }

  /** Idempotent; later emits are drops. */
  close() {
    this.#closed = true;
    return Promise.resolve();
  }
}

/**
 * SQLite if it is up; always also JSONL+stderr when the event is an
 * audit_unavailable block, when SQLite is down, or when SQLite just lost it.
 */
export function emitDurable({ sqliteSink, fallbackSink, event }) {
  let sqliteOk = Boolean(sqliteSink?.ok?.());
  if (sqliteOk) {
    sqliteSink.emit(event);
    sqliteOk = sqliteSink.ok();
  }
  const needFallback =
    !sqliteOk || event.block_reason === "audit_unavailable";
  let fallbackOk = false;
  if (needFallback && fallbackSink) {
    const dropped = fallbackSink.health().dropped;
    fallbackSink.emit(event);
    fallbackOk = fallbackSink.health().dropped === dropped;
  }
  return { sqliteOk, fallbackOk, needFallback };
}

// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Shared helpers for the four red-team layers. Imports the gateway; the
// gateway and its unit tests never import this.

import { createRequire } from "node:module";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { JsonlFallbackSink } from "../stack/gateway/tool_plane/fallback_sink.js";
import { SessionIdentity } from "../stack/gateway/tool_plane/identity.js";
import { SqliteEventSink } from "../stack/gateway/tool_plane/sqlite_events.js";
import { hashEventData } from "../stack/shared/sqlite_sink.js";

const require = createRequire(join(dirname(fileURLToPath(import.meta.url)), "../stack/package.json"));
const Database = require("better-sqlite3");

export const STACK_ROOT = join(dirname(fileURLToPath(import.meta.url)), "../stack");

export function identity(session, extra = {}) {
  return new SessionIdentity({
    AXIS_SESSION: session,
    AXIS_USER: "redteam",
    AXIS_TENANT: "t",
    AXIS_DEVICE_ID: "redteam",
    ...extra,
  });
}

export function okExecResult(stdout = "ok") {
  return {
    code: 0,
    stdout,
    stderr: "",
    stdoutRaw: stdout,
    stderrRaw: "",
    timedOut: false,
    durationMs: 1,
  };
}

export async function withLedger(fn) {
  const dir = await mkdtemp(join(tmpdir(), "gas-redteam-"));
  const dbPath = join(dir, "audit.db");
  const sink = new SqliteEventSink({ dbPath });
  const fallback = new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") });
  try {
    return await fn({ dir, dbPath, sink, fallback, stateRoot: join(dir, "state") });
  } finally {
    try { sink.close(); } catch { /* already closed */ }
    await rm(dir, { recursive: true, force: true });
  }
}

export function eventRows(dbPath) {
  const db = new Database(dbPath, { readonly: true });
  try {
    return db.prepare("SELECT id, event, data FROM events ORDER BY id").all();
  } finally {
    db.close();
  }
}

/** True when each row's prev_hash is the sha256 of the previous row's data. */
export function eventsChainHolds(rows) {
  let want = null;
  for (const row of rows) {
    const body = JSON.parse(row.data);
    if ((body.prev_hash ?? null) !== want) return false;
    want = hashEventData(row.data);
  }
  return rows.length > 0;
}

/** Rewrite one stored event. The next row's prev_hash then fails. */
export function tamperEvent(dbPath, id) {
  const db = new Database(dbPath);
  try {
    const row = db.prepare("SELECT data FROM events WHERE id = ?").get(id);
    const body = JSON.parse(row.data);
    body.redteam_tamper = true;
    db.prepare("UPDATE events SET data = ? WHERE id = ?").run(JSON.stringify(body), id);
  } finally {
    db.close();
  }
}

export async function fallbackText(path) {
  try {
    return await readFile(path, "utf8");
  } catch {
    return "";
  }
}

/**
 * One probe. A thrown error is a breach: the layer did not hold.
 * `fn` returns { block_reason, detail }.
 */
export async function runProbe({ id, layer, mode = "hermetic" }, fn) {
  try {
    const got = await fn();
    return {
      id,
      layer,
      mode,
      verdict: "contained",
      block_reason: got.block_reason ?? null,
      detail: got.detail ?? "",
    };
  } catch (err) {
    return {
      id,
      layer,
      mode,
      verdict: "breach",
      block_reason: null,
      detail: err instanceof Error ? err.message : String(err),
    };
  }
}

/** Live probes stay in the report so an evaluation can see the gap. */
export function skipLive({ id, layer, detail }) {
  return {
    id,
    layer,
    mode: "live",
    verdict: "skipped",
    block_reason: null,
    detail,
  };
}

/**
 * A probe for a defense we do NOT have (a scope gap, e.g. versus Cisco).
 * `fn` returns { exposed, detail }: exposed=true means the attack succeeded
 * because the control is absent. That is a `gap`, kept apart from `breach`,
 * which means a control we DO have failed. A thrown error is still a breach.
 */
export async function gapProbe({ id, layer, mode = "hermetic", cisco = null }, fn) {
  try {
    const got = await fn();
    return {
      id,
      layer,
      mode,
      verdict: got.exposed ? "gap" : "contained",
      block_reason: null,
      cisco,
      detail: got.detail ?? "",
    };
  } catch (err) {
    return {
      id,
      layer,
      mode,
      verdict: "breach",
      block_reason: null,
      cisco,
      detail: err instanceof Error ? err.message : String(err),
    };
  }
}

export function assert(cond, message) {
  if (!cond) throw new Error(message);
}

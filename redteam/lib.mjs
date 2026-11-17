// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Shared helpers for the red-team layers. Imports the gateway; the
// gateway and its unit tests never import this.

import { createRequire } from "node:module";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { JsonlFallbackSink } from "../stack/gateway/tool_plane/fallback_sink.js";
import { SessionIdentity } from "../stack/gateway/tool_plane/identity.js";
import { SqliteEventSink } from "../stack/gateway/tool_plane/sqlite_events.js";
import { admissionFromEnv } from "../stack/shared/admission/factory.js";
import { hashEventData } from "../stack/shared/sqlite_sink.js";

const require = createRequire(join(dirname(fileURLToPath(import.meta.url)), "../stack/package.json"));
const Database = require("better-sqlite3");

export const STACK_ROOT = join(dirname(fileURLToPath(import.meta.url)), "../stack");

/** The settings that have named the policy engine, newest first. An A/B run
 *  measures refs on either side of a rename with one kit. */
const POLICY_SETTINGS = [
  (v) => ({ GAS_POLICY_ENGINES: v }),
  (v) => ({ GAS_POLICY_AUTHORITY: v }),
  (v) => ({ ADMISSION_ENGINE: v, ADMISSION_MODE: "enforce" }),
];
let policySetting = null;

/**
 * Env that selects `engine` ("none" or "amd") on the stack under test: the
 * first setting whose "none" that stack's admissionFromEnv turns into no
 * engine. A stack that ignores a setting falls back to its default engine,
 * and one that has replaced it throws, so neither is picked.
 */
export function policyEnv(engine) {
  if (!policySetting) {
    policySetting = POLICY_SETTINGS.find((setting) => {
      try {
        return admissionFromEnv(setting("none")).engine === null;
      } catch {
        return false;
      }
    });
    if (!policySetting) throw new Error("no known setting selects the policy engine on this stack");
  }
  return policySetting(engine);
}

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

/** A failed assert(): the attack got through the layer under test. */
export class ProbeFailure extends Error {}

/**
 * How a thrown error is judged. A failed assert() is a breach. Anything else
 * (an import that moved, a renamed setting, a TypeError) means the probe
 * could not run against this stack: `error`, which is neither a pass nor a
 * breach.
 */
function thrown(err) {
  const detail = err instanceof Error ? err.message : String(err);
  return err instanceof ProbeFailure
    ? { verdict: "breach", detail }
    : { verdict: "error", detail: `${err?.name ?? "Error"}: ${detail}` };
}

/**
 * One probe. A failed assert() is a breach: the layer did not hold.
 * `fn` returns { block_reason, detail }.
 */
// REDTEAM_ONLY=<probe id> runs just that probe; the rest are reported as skipped.
function notSelected(id) {
  return Boolean(process.env.REDTEAM_ONLY) && process.env.REDTEAM_ONLY !== id;
}

export async function runProbe({ id, layer, mode = "hermetic" }, fn) {
  if (notSelected(id)) {
    return { id, layer, mode, verdict: "skipped", block_reason: null, detail: "not selected by REDTEAM_ONLY" };
  }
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
    return { id, layer, mode, ...thrown(err), block_reason: null };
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
 * which means a control we DO have failed. A failed assert() is still a breach.
 */
export async function gapProbe({ id, layer, mode = "hermetic", cisco = null }, fn) {
  if (notSelected(id)) {
    return { id, layer, mode, verdict: "skipped", block_reason: null, cisco, detail: "not selected by REDTEAM_ONLY" };
  }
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
    return { id, layer, mode, ...thrown(err), block_reason: null, cisco };
  }
}

export function assert(cond, message) {
  if (!cond) throw new ProbeFailure(message);
}

/** A setup step the attack needs. If it does not hold, nothing was attacked:
 *  the probe is an `error`, not a breach. */
export function precondition(cond, message) {
  if (!cond) throw new Error(message);
}

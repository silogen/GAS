// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// M1.1 structural state isolation. Not a classifier: undeclared cross-lease
// paths are not nameable. The only share is a runtime-authored envelope whose
// audience is a subset of the writer's lease cone (writer + descendants).
// Keyed on lease_id / parent_lease_id. No state_tree_id / channel_id.
//
// AXIS = can this syscall happen?
// D3   = can this authority continue?
// M1   = can this state be shared?

import { copyFileSync, existsSync, mkdirSync } from "node:fs";
import {
  isAbsolute,
  join,
  parse as parsePath,
  relative,
  resolve,
} from "node:path";

export const ENVELOPE_CODE = {
  ok: "ok",
  not_nameable: "not_nameable",
  cross_lease_state: "cross_lease_state",
  store_unavailable: "store_unavailable",
  invalid: "invalid",
};

const NAME_RE = /^[A-Za-z0-9._-]+$/;

export function stateRootFromAuditDb(auditDb, env = process.env) {
  const override = String(env.AXIS_STATE_ROOT || "").trim();
  if (override) return resolve(override);
  const db = resolve(auditDb || "./audit.db");
  const parsed = parsePath(db);
  return join(parsed.dir, `${parsed.name}.state`);
}

export function safeLeaseId(lease_id) {
  const s = String(lease_id || "");
  if (!s || s.length > 128 || !NAME_RE.test(s)) return null;
  return s;
}

export function workspacePath(stateRoot, lease_id) {
  const id = safeLeaseId(lease_id);
  if (!id) return null;
  return join(resolve(stateRoot), id);
}

export function tmpPath(stateRoot, lease_id) {
  const root = workspacePath(stateRoot, lease_id);
  return root ? join(root, "tmp") : null;
}

export function inboxPath(stateRoot, lease_id) {
  const root = workspacePath(stateRoot, lease_id);
  return root ? join(root, "inbox") : null;
}

/** WriteCapable {deploy} target — a per-lease deploy/output dir the connector
 *  exposes to AXIS as AXIS_DEPLOY. Only WriteCapable leases resolve it. */
export function deployPath(stateRoot, lease_id) {
  const root = workspacePath(stateRoot, lease_id);
  return root ? join(root, "deploy") : null;
}

export function ensureLeaseWorkspace(stateRoot, lease_id) {
  const root = workspacePath(stateRoot, lease_id);
  if (!root) return null;
  mkdirSync(join(root, "tmp"), { recursive: true });
  mkdirSync(join(root, "inbox"), { recursive: true });
  mkdirSync(join(root, "deploy"), { recursive: true });
  return root;
}

/** Resolve relPath inside workspace. `..` escape is not nameable. */
export function resolveInWorkspace(workspace, relPath) {
  if (!workspace) {
    return { ok: false, code: ENVELOPE_CODE.not_nameable, path: null };
  }
  const root = resolve(workspace);
  const target = resolve(root, String(relPath || ""));
  const rel = relative(root, target);
  if (!rel || rel.startsWith("..") || isAbsolute(rel)) {
    if (rel === "") return { ok: true, code: ENVELOPE_CODE.ok, path: root };
    return { ok: false, code: ENVELOPE_CODE.not_nameable, path: null };
  }
  return { ok: true, code: ENVELOPE_CODE.ok, path: target };
}

export function migrateEnvelopes(db) {
  if (!db) return;
  db.exec(`
    CREATE TABLE IF NOT EXISTS envelopes (
      writer_lease_id TEXT NOT NULL,
      name            TEXT NOT NULL,
      audience        TEXT NOT NULL,
      campaign_id     TEXT,
      created_at      REAL NOT NULL,
      PRIMARY KEY (writer_lease_id, name)
    );
  `);
  const cols = db.prepare("PRAGMA table_info(envelopes)").all().map((c) => c.name);
  if (!cols.includes("campaign_id")) {
    db.exec("ALTER TABLE envelopes ADD COLUMN campaign_id TEXT");
  }
}

function fail(code, extra = {}) {
  return { ok: false, replay: extra.replay === true, code, error: extra.error ?? code };
}

function ok(extra = {}) {
  return { ok: true, replay: extra.replay === true, code: ENVELOPE_CODE.ok, error: null, ...extra };
}

function normalizeAudience(audience) {
  if (!Array.isArray(audience) || audience.length === 0) return null;
  const out = [];
  for (const item of audience) {
    const id = safeLeaseId(item);
    if (!id) return null;
    if (id === "everyone" || id === "*") return null;
    out.push(id);
  }
  return out;
}

/**
 * Audience must be ⊆ writer's cone (writer + descendants). A child cannot
 * share up to a parent. A root cannot name a sibling root. There is no
 * audience=everyone.
 */
export function audienceInCone(cone, audience) {
  const set = new Set(cone || []);
  if (!set.size) return false;
  for (const id of audience) {
    if (!set.has(id)) return false;
  }
  return true;
}

/**
 * Project a named object into each audience workspace inbox. Audience members
 * name the object in their own tree; they never receive a path into the writer.
 */
export function declareEnvelope({
  db,
  cone,
  stateRoot,
  writer_lease_id,
  name,
  audience,
  sourceRelPath,
}) {
  if (!db) return fail(ENVELOPE_CODE.store_unavailable);
  const writer = safeLeaseId(writer_lease_id);
  const objectName = safeLeaseId(name);
  const recipients = normalizeAudience(audience);
  if (!writer || !objectName || !recipients) {
    return fail(ENVELOPE_CODE.invalid, { error: "writer, name, and audience required" });
  }
  if (!audienceInCone(cone, recipients)) {
    return fail(ENVELOPE_CODE.cross_lease_state, {
      error: "audience is not a subset of the writer's lease cone",
    });
  }

  const writerRoot = ensureLeaseWorkspace(stateRoot, writer);
  if (!writerRoot) return fail(ENVELOPE_CODE.invalid, { error: "writer workspace not nameable" });
  const srcRel = sourceRelPath == null || sourceRelPath === "" ? objectName : sourceRelPath;
  const src = resolveInWorkspace(writerRoot, srcRel);
  if (!src.ok) return fail(ENVELOPE_CODE.not_nameable);
  if (!existsSync(src.path)) {
    return fail(ENVELOPE_CODE.invalid, { error: "source object does not exist" });
  }

  const payload = JSON.stringify({ writer, name: objectName, audience: recipients });
  const prev = db
    .prepare(
      "SELECT writer_lease_id, name, audience FROM envelopes WHERE writer_lease_id = ? AND name = ?",
    )
    .get(writer, objectName);
  if (prev) {
    if (prev.audience !== payload) {
      return fail(ENVELOPE_CODE.invalid, { error: "envelope name already exists with a different audience" });
    }
    return ok({ replay: true, writer, name: objectName, audience: recipients });
  }

  for (const id of recipients) {
    const inbox = inboxPath(stateRoot, id);
    if (!inbox) return fail(ENVELOPE_CODE.invalid, { error: `audience ${id} not nameable` });
    mkdirSync(inbox, { recursive: true });
    const dest = join(inbox, objectName);
    copyFileSync(src.path, dest);
  }

  let campaign_id = null;
  try {
    const lease = db
      .prepare("SELECT campaign_id, parent_lease_id, lease_id FROM leases WHERE lease_id = ?")
      .get(writer);
    campaign_id =
      lease?.campaign_id || (!lease?.parent_lease_id ? lease?.lease_id : null) || null;
  } catch {
    campaign_id = null;
  }

  db.prepare(
    `INSERT INTO envelopes (writer_lease_id, name, audience, campaign_id, created_at)
     VALUES (?, ?, ?, ?, ?)`,
  ).run(writer, objectName, payload, campaign_id, Date.now() / 1000);

  return ok({ writer, name: objectName, audience: recipients });
}

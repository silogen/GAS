// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The authority epoch: what a lease was granted under. The ledger's writer
// (the broker process, or the gateway when it opens AUDIT_DB itself) issues
// it when it mints a turn's lease and checks it on every run it admits and
// every receipt it redeems.
//
// Two parts:
//   files  one digest over the files that decide what a lease may reach, as
//          the writer reads them from its own env: the catalog, the policy
//          of every envelope (a child inherits its parent's epoch and may run
//          at a narrower one), the AXIS capabilities, the lease limits and
//          the admission rules. Any change to any of them is a new epoch.
//   tools  the outside MCP tools the gateway offers, each as name@digest of
//          its description and schema. Only the gateway knows them, so this
//          part is the gateway's claim, recorded on the lease and on each
//          admit. A lease survives tools being withdrawn, not tools added.

import { createHash } from "node:crypto";
import { join } from "node:path";

import { capabilitiesPath } from "./axis_capabilities.js";
import { defaultCatalogPath } from "./catalog.js";
import { ENVELOPE, policyDir, policyPathForEnvelope } from "./envelope_policy.js";
import { leaseLimitsPath } from "./lease_limits.js";
import { digestFile } from "./policy_digest.js";

const MAX_TOOLS = 512;
const TOOL_ID = /^[A-Za-z0-9_.:-]{1,220}@[0-9a-f]{16}$/;

function sha256(text) {
  return `sha256:${createHash("sha256").update(text).digest("hex")}`;
}

// A file that cannot be read is its own value, so a change to it still counts.
function fileDigest(path) {
  try {
    return digestFile(path);
  } catch (e) {
    return `unreadable:${e?.code || "error"}`;
  }
}

function admissionRulesPath(env) {
  const set = String(env.ADMISSION_RULES || "").trim();
  return set || join(policyDir(env), "admission-rules.yaml");
}

function short(text) {
  return createHash("sha256").update(text).digest("hex").slice(0, 16);
}

/**
 * The tool part as the gateway claims it: sorted, unique, well formed. A set
 * too large to list is one id over all of it, so any change to it still shows
 * as a tool added.
 */
export function normalizeTools(tools) {
  if (!Array.isArray(tools)) return [];
  const out = [...new Set(tools.filter((t) => typeof t === "string" && TOOL_ID.test(t)))].sort();
  return out.length > MAX_TOOLS ? [`_overflow@${short(JSON.stringify(out))}`] : out;
}

/** One offered tool as the epoch names it: name@digest of what the model is told about it. */
export function toolId(name, { description = null, inputSchema = null } = {}) {
  const n = String(name ?? "");
  const shown = /^[A-Za-z0-9_.:-]{1,200}$/.test(n) ? n : `_name.${short(n)}`;
  return `${shown}@${short(JSON.stringify({ name: n, description, inputSchema }))}`;
}

/** The files part, from this process's env, read now. */
export function authorityFiles(env = process.env) {
  const dir = policyDir(env);
  const parts = {
    catalog: fileDigest(String(env.AXIS_CATALOG || "").trim() || defaultCatalogPath()),
    policies: Object.values(ENVELOPE).map((e) => fileDigest(policyPathForEnvelope(e, env))),
    capabilities: fileDigest(capabilitiesPath(dir)),
    limits: fileDigest(leaseLimitsPath(dir)),
    admission_rules: fileDigest(admissionRulesPath(env)),
  };
  return sha256(JSON.stringify(parts));
}

/**
 * The epoch a lease is granted under: { id, files, tools }. `files` is the
 * digest the caller names, or a read of the files now. A mint passes the
 * digest of what the writer loaded; a check passes a fresh read.
 */
export function authorityEpoch({ tools = [], env = process.env, files = null } = {}) {
  const filePart = files ?? authorityFiles(env);
  const list = normalizeTools(tools);
  return { id: sha256(JSON.stringify({ files: filePart, tools: list })), files: filePart, tools: list };
}

/** The stamp as the lease row keeps it (JSON text), or null. */
export function stampText(epoch) {
  return epoch ? JSON.stringify({ files: epoch.files, tools: epoch.tools }) : null;
}

/** A lease row's stamp, or null when it has none (minted before epochs, or a work-root). */
export function parseStamp(text) {
  if (typeof text !== "string" || !text) return null;
  try {
    const s = JSON.parse(text);
    if (typeof s?.files !== "string") return null;
    const tools = normalizeTools(s.tools);
    return { id: sha256(JSON.stringify({ files: s.files, tools })), files: s.files, tools };
  } catch {
    return null;
  }
}

/**
 * Is `current` within what `granted` was granted under? Same files, and no
 * tool offered now that was not offered then. `checkTools: false` checks the
 * files only (the sandbox helper's redeem, which knows no tools).
 * @returns {{ ok: boolean, reason: null|"files_changed"|"tools_added", added?: string[] }}
 */
export function epochWithin(granted, current, { checkTools = true } = {}) {
  if (!granted) return { ok: true, reason: null };
  if (!current || current.files !== granted.files) return { ok: false, reason: "files_changed" };
  if (!checkTools) return { ok: true, reason: null };
  const had = new Set(granted.tools);
  const added = current.tools.filter((t) => !had.has(t));
  return added.length ? { ok: false, reason: "tools_added", added: added.slice(0, 16) } : { ok: true, reason: null };
}

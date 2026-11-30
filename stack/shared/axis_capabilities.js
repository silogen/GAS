// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Named AXIS capabilities. A catalog row may list names ("axis": ["rocm"]);
// the platform's pinned axis-capabilities.yaml, beside the envelope
// policies, is the only place a name turns into paths. A capability adds
// read-only paths and, outside ReadOnly, device nodes and with them AXIS's
// GPU passthrough (amd.gpu_passthrough: the GPU runtime's syscalls, which the
// envelope's blocked_syscalls still override); writes, denies, other
// syscalls, limits and network stay with the envelope. A lease records the
// names it was granted, and its policy is its envelope's policy plus those.
// The file may also list capabilities every lease gets (every_lease: GAS's
// pinned skill set, shared/skills.js); those add read-only paths only.

import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { parse as parseYaml, parseDocument } from "yaml";

import { authorityDigest } from "./authority_manifest.js";
import { normalizeAxis } from "./catalog.js";
import { digestFile, pinnedDigest, productionAbortIfDigestMismatch } from "./policy_digest.js";

const DEFINITION_KEYS = new Set(["description", "read_only", "devices", "gpu_passthrough"]);

export function capabilitiesPath(dir) {
  return join(dir, "axis-capabilities.yaml");
}

function plainAbsolute(path) {
  return (
    typeof path === "string" &&
    path.startsWith("/") &&
    !/[{}~*?]/.test(path) &&
    !path.split("/").includes("..")
  );
}

/** Validate a parsed axis-capabilities.yaml; name -> { read_only, devices, gpu_passthrough }. Throws. */
export function capabilityDefinitions(doc) {
  if (doc?.version !== 1 || !doc.capabilities || typeof doc.capabilities !== "object" || Array.isArray(doc.capabilities)) {
    throw new Error("axis-capabilities: version 1 and a capabilities map are required");
  }
  const defs = new Map();
  for (const [name, def] of Object.entries(doc.capabilities)) {
    normalizeAxis([name]);
    if (!def || typeof def !== "object" || Array.isArray(def)) {
      throw new Error(`axis-capabilities ${name}: must be a map`);
    }
    for (const key of Object.keys(def)) {
      if (!DEFINITION_KEYS.has(key)) {
        throw new Error(`axis-capabilities ${name}: ${key} is not allowed (only read_only, devices and gpu_passthrough)`);
      }
    }
    const read_only = def.read_only ?? [];
    const devices = def.devices ?? [];
    if (!Array.isArray(read_only) || !read_only.every(plainAbsolute)) {
      throw new Error(`axis-capabilities ${name}: read_only must list plain absolute paths`);
    }
    if (!Array.isArray(devices) || !devices.every((p) => plainAbsolute(p) && p.startsWith("/dev/"))) {
      throw new Error(`axis-capabilities ${name}: devices must list paths under /dev/`);
    }
    if (read_only.length + devices.length === 0) {
      throw new Error(`axis-capabilities ${name}: grants nothing`);
    }
    if (def.gpu_passthrough !== undefined && def.gpu_passthrough !== true) {
      throw new Error(`axis-capabilities ${name}: gpu_passthrough may only be true`);
    }
    // Passthrough rides on the devices: refused where they are (ReadOnly, every_lease).
    if (def.gpu_passthrough && devices.length === 0) {
      throw new Error(`axis-capabilities ${name}: gpu_passthrough needs devices`);
    }
    defs.set(name, { read_only: [...read_only], devices: [...devices], gpu_passthrough: def.gpu_passthrough === true });
  }
  return defs;
}

/** The capabilities every lease gets (every_lease): each defined, none with devices. Throws. */
export function everyLeaseNames(doc, defs) {
  const names = normalizeAxis(doc?.every_lease ?? []);
  for (const name of names) {
    const def = defs.get(name);
    if (!def) throw new Error(`axis-capabilities every_lease: ${name} is not defined`);
    if (def.devices.length > 0) throw new Error(`axis-capabilities every_lease: ${name} grants devices, which not every lease may have`);
  }
  return names;
}

/**
 * The capability definitions in `dir`, checked against the authority manifest
 * when one is configured, else their pin (the sibling axis-capabilities.digest,
 * required). { ok, reason, defs, everyLease, digest }; a missing file is ok with
 * no definitions, so a platform without one grants none.
 */
export function loadCapabilities(dir, env = process.env) {
  const path = capabilitiesPath(dir);
  if (!existsSync(path)) return { ok: true, reason: "none", defs: new Map(), everyLease: [], digest: null };
  const actual = digestFile(path);
  const signed = authorityDigest("axis-capabilities", env);
  const pin = productionAbortIfDigestMismatch({
    actualDigest: actual,
    expectedDigest: signed !== undefined ? signed : pinnedDigest(path.replace(/\.yaml$/, ".digest")),
    required: true,
  });
  if (pin.abort) return { ok: false, reason: `capabilities_${pin.reason}`, defs: new Map(), everyLease: [], digest: actual };
  try {
    const doc = parseYaml(readFileSync(path, "utf8"));
    const defs = capabilityDefinitions(doc);
    return { ok: true, reason: "ok", defs, everyLease: everyLeaseNames(doc, defs), digest: actual };
  } catch (e) {
    return { ok: false, reason: "capabilities_invalid", error: e.message, defs: new Map(), everyLease: [], digest: actual };
  }
}

/** Throws unless every catalog row's `axis` names a defined capability and no
 *  capability that grants devices sits on a ReadOnly row. */
export function assertCatalogCapabilities(catalog, defs) {
  for (const row of catalog?.rows ?? []) {
    for (const name of normalizeAxis(row.axis)) {
      const def = defs.get(name);
      if (!def) throw new Error(`catalog ${row.label}: unknown AXIS capability ${name}`);
      if (def.devices.length > 0 && row.envelope === "ReadOnly") {
        throw new Error(`catalog ${row.label}: ${name} grants devices, which a ReadOnly row cannot have`);
      }
    }
  }
}

/** The capability names the catalog row `label` grants a lease at `envelope`:
 *  none unless the lease got the row's own envelope. */
export function rowCapabilities(catalog, label, envelope) {
  const row = (catalog?.rows ?? []).find((r) => r.label === label);
  if (!row || row.envelope !== envelope) return [];
  return normalizeAxis(row.axis);
}

function addPaths(doc, key, paths) {
  if (paths.length === 0) return;
  const path = ["filesystem", key];
  if (!doc.hasIn(path)) doc.setIn(path, doc.createNode([]));
  const seq = doc.getIn(path, true);
  const have = new Set(seq.items.map((n) => (n && typeof n === "object" && "value" in n ? n.value : n)));
  for (const p of paths) {
    if (!have.has(p)) seq.add(doc.createNode(p));
    have.add(p);
  }
}

/**
 * The policy of a lease at `envelope` granted `names`: its envelope policy
 * `baseText` with each capability's read-only paths, and outside ReadOnly its
 * devices as read-write and its GPU passthrough. The same inputs give the same
 * text, so the same digest.
 */
export function composePolicyText(baseText, names, defs, { envelope, capabilitiesDigest = null }) {
  const doc = parseDocument(baseText);
  const readOnly = [];
  const readWrite = [];
  let passthrough = false;
  const granted = normalizeAxis(names);
  for (const name of granted) {
    const def = defs.get(name);
    if (!def) throw new Error(`unknown AXIS capability ${name}`);
    readOnly.push(...def.read_only);
    if (envelope !== "ReadOnly") {
      readWrite.push(...def.devices);
      passthrough ||= def.gpu_passthrough;
    }
  }
  addPaths(doc, "read_only", readOnly);
  addPaths(doc, "read_write", readWrite);
  if (passthrough) doc.setIn(["amd", "gpu_passthrough"], true);
  const from = capabilitiesDigest ? ` (axis-capabilities ${capabilitiesDigest})` : "";
  return `# ${envelope} policy with AXIS capabilities ${granted.join(", ")}${from}.\n${doc.toString()}`;
}

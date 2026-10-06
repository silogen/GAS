// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// File adapter: freeze is content-addressed bytes. Precondition is dest
// content hash (zeros if missing). apply CAS-writes. The broker does not
// learn the filesystem. Dest is a relative path, never a credential.

import { createHash } from "node:crypto";
import { mkdirSync, writeFileSync, existsSync, readFileSync } from "node:fs";
import { dirname, join, posix, resolve, sep } from "node:path";

import { APPLY_STATUS, EFFECT_TYPE, canonicalDest } from "./effect_grant.js";

export const FILE_EMPTY = "0".repeat(40);

function sha256(buf) {
  return `sha256:${createHash("sha256").update(buf).digest("hex")}`;
}

export function freezeFile(bytes) {
  if (bytes == null) return { ok: false, reason: "no_bytes", manifest: [] };
  const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(String(bytes));
  const hash = sha256(buf);
  return { ok: true, reason: null, manifest: [{ path: "bytes", hash }], hash, bytes: buf };
}

export function filePrecondition(destRoot, dest) {
  const canon = canonicalDest({ dest, effect_type: EFFECT_TYPE.fileWrite }, null);
  if (!canon) return { ok: false, reason: "bad_dest", precondition: null, abs: null };
  const abs = resolve(destRoot, ...canon.path.split(posix.sep));
  const root = resolve(destRoot);
  if (!abs.startsWith(root + sep) && abs !== root) {
    return { ok: false, reason: "bad_dest", precondition: null, abs: null };
  }
  if (!existsSync(abs)) return { ok: true, reason: null, precondition: FILE_EMPTY, abs };
  return { ok: true, reason: null, precondition: sha256(readFileSync(abs)), abs };
}

export function applyFile({ destRoot, dest, precondition, bytes, ticket }) {
  if (!String(ticket || "").startsWith("tkt_")) {
    return { ok: false, reason: "no_ticket", status: null };
  }
  const frozen = freezeFile(bytes);
  if (!frozen.ok) return { ok: false, reason: frozen.reason, status: null };
  const have = filePrecondition(destRoot, dest);
  if (!have.ok) return { ok: false, reason: have.reason, status: null };
  if (have.precondition !== String(precondition || "")) {
    return { ok: false, reason: "stale_dest", status: APPLY_STATUS.stale };
  }
  mkdirSync(dirname(have.abs), { recursive: true });
  writeFileSync(have.abs, frozen.bytes);
  if (sha256(readFileSync(have.abs)) !== frozen.hash) {
    return { ok: false, reason: "copy_mismatch", status: null };
  }
  return { ok: true, reason: null, status: APPLY_STATUS.applied };
}

export { FILE_EMPTY as ZERO_LIKE_FILE };
